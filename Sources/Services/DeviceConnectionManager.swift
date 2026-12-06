//
//  DeviceConnectionManager.swift
//  Minimuxer
//
//  Created by Magesh K on 16/08/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

import Foundation
internal import MinimuxerCommon
internal import DeviceGatewayAPI

actor DeviceConnectionManager {
    let deviceProvider: DeviceProvider
    var gateway: any DeviceGatewayAPI {
        deviceProvider.gateway
    }

    private var interfacesCache: Set<NetInfo> = []
    private var connectionConfigCache: ConnectionConfigBinding?
    private var lastConnectionMode: DeviceConnectionMode? = nil
    
    // local vpn params
    var vpnIface: TunnelNetInfo?
    var reportedPeerIp: String?
    var derivedPeerIp: String?
    var derivedPeerSubnetMask: String?
    var isDerivedPeerIpReachable = false
    var overridePeerIp: String?
    var isOverridePeerIpReachable = false

    // Last peer that probed reachable, held across transient failures.
    private var lastKnownGoodPeer: CandidatePeer?
    private var lastKnownGoodTunnel: TunnelNetInfo?
    private var consecutiveFailedRefreshes = 0
    private static let maxConsecutiveFailedRefreshes = 5

    /// True while we are holding the last-known-good peer after transient
    /// probe failures (tunnel up, probe failed). refreshEndpoint must not
    /// clear the endpoint in this state.
    var isHoldingLastKnownPeer: Bool {
        consecutiveFailedRefreshes > 0
            && consecutiveFailedRefreshes < Self.maxConsecutiveFailedRefreshes
            && lastKnownGoodPeer != nil
    }

    // remote server params
    var remoteServerIp: String?
    var isRemoteServerIpReachable = false

    private let lock = NSLock()
    private nonisolated(unsafe) var cachedDeviceProbeTimeout: Int

    nonisolated var deviceProbeTimeout: Int {
        get { lock.withLock { cachedDeviceProbeTimeout } }
        set { lock.withLock { cachedDeviceProbeTimeout = newValue } }
    }

    init(deviceProvider: DeviceProvider, deviceProbeTimeout: Int = MinimuxerConstants.defaultTCPProbeTimeoutMs) {
        self.deviceProvider = deviceProvider
        self.cachedDeviceProbeTimeout = deviceProbeTimeout
    }

    func bindConnectionConfig(_ binding: ConnectionConfigBinding) {
        connectionConfigCache = binding
        // ensure started if not started already
        let connectionMode = binding.getConnectionMode()
        verboseLog("""
        [minimuxer] [iface] preferred connection mode set in binding
          • mode: .\(connectionMode) 
          • overrideTunnelPeerIp: \(binding.getOverrideTunnelPeerIp()) 
          • remoteServerIp: \(binding.getRemoteServerIp()) 
        
        """)
    }
    
    func getPreferredConnectionMode() -> DeviceConnectionMode {
        connectionConfigCache?.getConnectionMode() ?? .notConfigured
    }

    private func tcpProbe(_ ip: String?) async -> Bool {
        guard let ip, !ip.isEmpty else {
            debugLog("[minimuxer] [iface] tcpProbe skipped — IP is nil or empty")
            return false
        }
        let currentProtocol = gateway.pairingFileType
        let currentPort = gateway.servicePort
        var reachable = NetworkUtils.testTCP(ip: ip, port: currentPort, timeoutMs: deviceProbeTimeout)

        if !reachable {
            // The raw probe is a single instant sample: a non-blocking
            // connect() + one poll(). Under cellular the route to the
            // tunnel peer flaps during interface churn, so a lone sample
            // can fail fast (POLLERR in <25 ms in the 2026-12-05 log)
            // while the loopback itself works. Confirm with a
            // Network-framework probe before reporting the peer down:
            // NWConnection evaluates the path through the VPN and waits
            // for .ready instead of failing at the first routing error.
            // Same pattern as EMProxyImpl.probeHost.
            let nwResult = await NetworkUtils.probeTCPWithNWConnection(ip: ip, port: currentPort)
            reachable = (nwResult == .reachable || nwResult == .refused)
            debugLog("[minimuxer] [iface] tcpProbe \(ip):\(currentPort) raw probe failed, NWConnection probe -> \(nwResult)")
        }

        if !reachable, let resolver = connectionConfigCache?.resolveServicePort {
            let current = ServicePort(protocolType: currentProtocol, port: currentPort)
            let resolved = await resolver(current)

            if resolved.port != currentPort {
                // retry probe after resolving new target port
                let newPortReachable = NetworkUtils.testTCP(ip: ip, port: resolved.port, timeoutMs: deviceProbeTimeout)
                if newPortReachable {
                    gateway.setPort(resolved.port, for: currentProtocol)
                    reachable = true
                }
            }
        }
        debugLog("[minimuxer] [iface] tcpProbe \(ip):\(gateway.servicePort) (protocol: .\(gateway.pairingFileType)) -> \(reachable ? "reachable" : "unreachable")")
        return reachable
    }

    @discardableResult
    func refresh(quietScan: Bool = false, forceRediscovery: Bool = false) async -> Bool {
        let connectionMode = getPreferredConnectionMode()
        defer { lastConnectionMode = connectionMode }

        switch connectionMode {
            case .notConfigured:
                debugLog("[minimuxer] [iface] connection mode not configured. skipping refresh...")
                return false
            
            case .localVPN:
                // Cache-first fast path: reuse the already-discovered
                // peer instead of re-deriving it from the route table
                // on every call. The install-preflight probe
                // (isLoopbackReady) calls refreshEndpoint() every
                // 200 ms, and each call used to re-run the full
                // interface scan + route-table candidate derivation +
                // parallel TCP probes even though the peer was already
                // known and unchanged. Now, when the network path has
                // NOT changed (forceRediscovery == false, i.e. the
                // caller is polling rather than reporting a path
                // event) and a peer is already cached, probe ONLY
                // that one IP at the current service port:
                //  • override set -> probe only the override IP, never
                //    derive candidates; reachable -> use it, and the
                //    endpoint is updated by refreshEndpoint() exactly
                //    as before. Unreachable -> the endpoint is cleared
                //    by refreshEndpoint() (no fallback to the derived
                //    peer, keeping the override-exclusive semantics).
                //  • no override -> probe only the cached discovered
                //    peer (the IP Connection Config already shows).
                //    Reachable -> use it directly. Unreachable -> fall
                //    through to full re-derivation below, so a moved
                //    peer is still found.
                // Full re-derivation still runs whenever there is no
                // cached peer/tunnel yet, the mode just changed, or
                // the caller reports a network path change.
                if !forceRediscovery,
                   lastConnectionMode == connectionMode,
                   let tunnel = vpnIface {
                    let rawOverride = connectionConfigCache?.getOverrideTunnelPeerIp()
                    let overrideIp = (rawOverride?.isEmpty ?? true) ? nil : rawOverride
                    if let overrideIp {
                        let lastOverrideIp = overridePeerIp
                        let lastReachable = isOverridePeerIpReachable
                        overridePeerIp = overrideIp
                        isOverridePeerIpReachable = await tcpProbe(overrideIp)
                        connectionConfigCache?.setOverrideTunnelPeerReachable(isOverridePeerIpReachable)
                        if isOverridePeerIpReachable {
                            // The tunnel just proved itself up: drop
                            // any transient-failure hold on the
                            // (unused here) derived peer, so a stale
                            // hold cannot block the endpoint update.
                            consecutiveFailedRefreshes = 0
                        }
                        if lastOverrideIp != overrideIp || lastReachable != isOverridePeerIpReachable {
                            debugLog("[minimuxer] [iface] cached override peer \(overrideIp) reachable: \(isOverridePeerIpReachable) — skipped re-derivation")
                            return true
                        }
                        debugLog("[minimuxer] [iface] cached override peer \(overrideIp) unchanged — skipped re-derivation")
                        return false
                    }
                    if let cachedPeer = derivedPeerIp, !cachedPeer.isEmpty {
                        let lastReachable = isDerivedPeerIpReachable
                        if await tcpProbe(cachedPeer) {
                            isDerivedPeerIpReachable = true
                            consecutiveFailedRefreshes = 0
                            lastKnownGoodPeer = CandidatePeer(tunnel: tunnel, ip: cachedPeer, mask: derivedPeerSubnetMask)
                            lastKnownGoodTunnel = tunnel
                            connectionConfigCache?.setTunnelPeerReachable(true)
                            if lastReachable != true {
                                debugLog("[minimuxer] [iface] cached peer \(cachedPeer) reachable again — skipped re-derivation")
                                return true
                            }
                            debugLog("[minimuxer] [iface] cached peer \(cachedPeer) unchanged — skipped re-derivation")
                            return false
                        }
                        // Cached peer unreachable: fall through to full
                        // re-derivation so a moved peer is found.
                        debugLog("[minimuxer] [iface] cached peer \(cachedPeer) unreachable, re-deriving from route table...")
                    }
                }
                // cache last state in locals
                let lastInterfacesCache = interfacesCache
                let lastVpnIface = vpnIface
                let lastReportedPeer = reportedPeerIp
                let lastDerivedPeer = derivedPeerIp
                let lastDerivedPeerMask = derivedPeerSubnetMask
                let lastOverrideIp = overridePeerIp
                let lastIsDerivedPeerIpReachable = isDerivedPeerIpReachable
                let lastIsOverridePeerIpReachable = isOverridePeerIpReachable
                // set new states
                interfacesCache = NetworkIfaceScanner.scan(quiet: quietScan)
                
                let (resolvedTunnel, candidatePeer, isDerivedReachable) = await resolveLocalVPNTunnel(from: interfacesCache)
                // A failed probe while the tunnel is up is a transient
                // failure (route churn under cellular), not a disconnect:
                // hold the last-known-good peer instead of reporting
                // "no tunnel". Only a genuinely missing tunnel, or 5
                // consecutive failed refreshes, clears it.
                let holdingPeer: Bool
                if isDerivedReachable {
                    consecutiveFailedRefreshes = 0
                    lastKnownGoodTunnel = resolvedTunnel
                    lastKnownGoodPeer = candidatePeer
                    holdingPeer = false
                } else if resolvedTunnel != nil, lastKnownGoodPeer != nil,
                          consecutiveFailedRefreshes + 1 < Self.maxConsecutiveFailedRefreshes {
                    consecutiveFailedRefreshes += 1
                    holdingPeer = true
                } else {
                    if !isDerivedReachable { consecutiveFailedRefreshes += 1 }
                    if consecutiveFailedRefreshes >= Self.maxConsecutiveFailedRefreshes {
                        lastKnownGoodPeer = nil
                        lastKnownGoodTunnel = nil
                    }
                    holdingPeer = false
                }
                vpnIface = holdingPeer ? lastKnownGoodTunnel : resolvedTunnel
                reportedPeerIp = vpnIface?.linkLayerDestinationIP?.v4?.host
                derivedPeerIp = holdingPeer ? lastKnownGoodPeer?.ip : candidatePeer?.ip
                derivedPeerSubnetMask = holdingPeer ? lastKnownGoodPeer?.mask : candidatePeer?.mask
                isDerivedPeerIpReachable = isDerivedReachable

                let rawOverrideIp = connectionConfigCache?.getOverrideTunnelPeerIp()
                overridePeerIp = (rawOverrideIp?.isEmpty ?? true) ? nil : rawOverrideIp
                isOverridePeerIpReachable = await tcpProbe(overridePeerIp)
            
                let isOverrideIpUnchanged = lastOverrideIp == overridePeerIp
                let isDerivedIpUnchanged = lastDerivedPeer == derivedPeerIp && lastDerivedPeerMask == derivedPeerSubnetMask
                let isReportedIpUnchanged = lastReportedPeer == reportedPeerIp
                if lastConnectionMode == connectionMode &&
                    lastInterfacesCache == interfacesCache &&
                    isOverrideIpUnchanged && isDerivedIpUnchanged && isReportedIpUnchanged &&
                    lastIsDerivedPeerIpReachable == isDerivedPeerIpReachable &&
                    lastIsOverridePeerIpReachable == isOverridePeerIpReachable
                {
                    debugLog("[minimuxer] [iface] no interface state changes detected, skipping refresh")
                    return false
                }
                
                // continue updating
                debugLog("[minimuxer] [iface] using the first uTun vpn interface info")
                // set states for this mode
                // NOTE: we do not alter user configured remote override peer IP
                connectionConfigCache?.setTunnelIfaceIp(vpnIface?.interfaceAddresses.v4.first?.host)
                connectionConfigCache?.setTunnelIfaceSubnetMask(vpnIface?.interfaceAddresses.v4.first?.mask)
                connectionConfigCache?.setTunnelPeerIp(derivedPeerIp)
                connectionConfigCache?.setTunnelPeerSubnetMask(derivedPeerSubnetMask)
                connectionConfigCache?.setTunnelPeerReachable(isDerivedPeerIpReachable)
                connectionConfigCache?.setOverrideTunnelPeerReachable(isOverridePeerIpReachable)
                // clear auto discovered reachability state
                connectionConfigCache?.setRemoteReachable(false)
            
                debugLog("""
                [minimuxer] [iface] refresh - rescan routes
                  • mode: .\(connectionMode)
                  • local iface count: \(interfacesCache.count)
                  • probable-vpn host: \(vpnIface?.interfaceAddresses.v4.first?.host ?? "nil")
                  • probable-vpn mask: \(vpnIface?.interfaceAddresses.v4.first?.mask ?? "nil")
                  • probable-vpn destination gateway IP: \(reportedPeerIp ?? "nil")
                  • probable-vpn derived peer IP: \(derivedPeerIp ?? "nil")
                  • probable-vpn derived peer mask: \(derivedPeerSubnetMask ?? "nil")
                  • override peer IP: \(overridePeerIp ?? "nil")
                  • override peer reachable: \(isOverridePeerIpReachable)
                
                """)
                return true

            case .remoteServer:
                let rawServerIp = connectionConfigCache?.getRemoteServerIp()
                let serverIp = (rawServerIp?.isEmpty ?? true) ? nil : rawServerIp
                let reachable = await tcpProbe(serverIp)
                if self.lastConnectionMode == connectionMode && serverIp == remoteServerIp && reachable == isRemoteServerIpReachable {
                    debugLog("[minimuxer] [iface] no remote server state changes detected, skipping refresh")
                    return false
                }
                remoteServerIp = serverIp
                isRemoteServerIpReachable = reachable
                // set states for this mode
                // NOTE: we do not alter user configured remote server IP
                connectionConfigCache?.setRemoteReachable(reachable)
                // clear auto discovered states but not explicit override!
                connectionConfigCache?.setTunnelIfaceIp(nil)
                connectionConfigCache?.setTunnelIfaceSubnetMask(nil)
                connectionConfigCache?.setTunnelPeerIp(nil)
                connectionConfigCache?.setTunnelPeerSubnetMask(nil)
                connectionConfigCache?.setTunnelPeerReachable(false)
                connectionConfigCache?.setOverrideTunnelPeerReachable(false)
                reportedPeerIp = nil
            
                debugLog("""
                [minimuxer] [iface] refresh
                  • mode: .\(connectionMode)
                  • remote server IP: \(remoteServerIp ?? "nil")
                  • remote server reachable: \(isRemoteServerIpReachable)
                
                """)
                return true
        }
    }

    struct CandidatePeer: Equatable, Sendable {
        let tunnel: TunnelNetInfo
        let ip: String
        let mask: String?
    }

    static func resolveCandidateTunnels(from interfaces: Set<NetInfo>) -> [TunnelNetInfo] {
        interfaces
            .compactMap { $0 as? TunnelNetInfo }
            .filter {
                $0.tunnelType == .utun &&
                !$0.interfaceAddresses.v4.isEmpty &&
                // A link-local IPv6 address (fe80::) is auto-assigned on
                // every interface and is never used as a peer candidate,
                // so it must not exclude the whole tunnel. Only a
                // non-link-local IPv6 address excludes it.
                !$0.interfaceAddresses.v6.contains { !$0.lowercased().hasPrefix("fe80:") }
            }
            .sorted { $0.name < $1.name }
    }

    static func resolveCandidatePeers(from interfaces: Set<NetInfo>, excluding excludedPeerIPs: [String] = []) -> [CandidatePeer] {
        resolveCandidateTunnels(from: interfaces).flatMap { resolveCandidatePeers(for: $0, excluding: excludedPeerIPs) }
    }

    private func resolveLocalVPNTunnel(from interfaces: Set<NetInfo>) async -> (tunnel: TunnelNetInfo?, candidatePeer: CandidatePeer?, isReachable: Bool) {
        // User-configured exclusion list (Connection Config): these
        // addresses are never candidates for the loopback peer — not
        // even worth probing. Applies only to auto-discovered
        // candidates here; the override IP never passes through
        // this filter.
        let excludedPeerIPs = connectionConfigCache?.getExcludedPeerIPs() ?? []
        // pick all candidate peer ips
        let candidates = Self.resolveCandidatePeers(from: interfaces, excluding: excludedPeerIPs)
        guard !candidates.isEmpty else { return (nil, nil, false) }

        // parallelized tcp service port probing on all candidate ips
        let resolved = await withTaskGroup(of: CandidatePeer?.self, returning: CandidatePeer?.self) { group in
            for candidate in candidates {
                group.addTask { await self.tcpProbe(candidate.ip) ? candidate : nil }
            }
            for await case let candidate? in group {
                group.cancelAll()
                return candidate
            }
            return nil
        }

        if let resolved {
            return (resolved.tunnel, resolved, true)
        }

        // Probes failed but the tunnel is up: return the first
        // candidate's tunnel so the caller can tell "tunnel up, probe
        // failed" apart from "no tunnel". The peer stays nil.
        return (candidates[0].tunnel, nil, false)
    }

    private static func isValidCandidatePeer(_ ip: String, for tunnel: TunnelNetInfo, excluding excludedPeerIPs: [String]) -> Bool {
        // User-configured exclusion list (Connection Config): never
        // treat these as the loopback peer. Checked first so an
        // excluded candidate is dropped before any probing.
        guard !isExcludedPeer(ip, excluding: excludedPeerIPs) else {
            return false
        }
        guard !ip.isEmpty,
               ip != "0.0.0.0",             // reject catch all  addr (not unicast connectable)
               ip != "default",             // reject default    addr (not unicast connectable)
               ip != "255.255.255.255",     // reject broadcast  addr (not unicast connectable)
              !ip.hasPrefix("127."),        // reject localhost  addr (not preferred coz ourself)
              !ip.hasPrefix("224."),        // reject multicast  addr (not unicast connectable)
              !ip.hasPrefix("239."),        // private multicast addr (not unicast connectable)
              !isCGNATAddress(ip) else      // reject CGNAT 100.64.0.0/10 (carrier NAT / mesh VPN: accepts TCP but does not speak the loopback protocol)
        {
            return false
        }
        // Reject self-addresses
        let isSelf = tunnel.interfaceAddresses.v4.contains { $0.host == ip }
        return !isSelf
    }

    /// True when `ip` matches any exclusion entry: a bare IPv4 address
    /// matches itself; `a.b.c.d/n` matches the whole CIDR block.
    /// Malformed entries never match (ignored, not fatal). IPv4 only —
    /// auto-discovered candidates are IPv4.
    private static func isExcludedPeer(_ ip: String, excluding entries: [String]) -> Bool {
        guard let ipValue = ipv4Value(ip) else { return false }
        for rawEntry in entries {
            let entry = rawEntry.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !entry.isEmpty else { continue }
            if let slash = entry.firstIndex(of: "/") {
                let base = String(entry[..<slash])
                let prefixText = String(entry[entry.index(after: slash)...])
                guard let baseValue = ipv4Value(base),
                      let prefix = Int(prefixText), (0...32).contains(prefix) else { continue }
                let mask: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << (32 - prefix))
                if ipValue & mask == baseValue & mask { return true }
            } else if let entryValue = ipv4Value(entry) {
                if entryValue == ipValue { return true }
            }
        }
        return false
    }

    private static func ipv4Value(_ string: String) -> UInt32? {
        let parts = string.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard let octet = UInt8(part) else { return nil }
            value = (value << 8) | UInt32(octet)
        }
        return value
    }

    /// 100.64.0.0/10 (RFC 6598 shared address space): first octet 100,
    /// second octet 64-127. Used by carrier-grade NAT and mesh VPNs.
    /// Such a peer accepts a TCP probe but never speaks the loopback
    /// protocol, so picking it breaks the tunnel with an early EOF.
    private static func isCGNATAddress(_ ip: String) -> Bool {
        let parts = ip.split(separator: ".")
        guard parts.count == 4,
              let first = Int(parts[0]), first == 100,
              let second = Int(parts[1]), (64...127).contains(second) else {
            return false
        }
        return true
    }

    private static func resolveCandidatePeers(for tunnel: TunnelNetInfo, excluding excludedPeerIPs: [String]) -> [CandidatePeer] {
        var candidates: [CandidatePeer] = []
        var seen = Set<String>()

        func addCandidate(_ ip: String?, mask: String?) {
            guard let ip = ip, isValidCandidatePeer(ip, for: tunnel, excluding: excludedPeerIPs), !seen.contains(ip) else { return }
            seen.insert(ip)
            let candidate = CandidatePeer(tunnel: tunnel, ip: ip, mask: mask)
            candidates.append(candidate)
        }

        // Priority 1: Destination Gateway from route table
        for route in tunnel.destinationRoutes {
            addCandidate(route.gatewayIPv4, mask: "255.255.255.255")
        }
        // Priority 2: Target Destination IP from route table (preserves route destination subnet mask)
        for route in tunnel.destinationRoutes {
            addCandidate(route.destinationIPv4, mask: route.destinationIPv4Mask)
        }
        // Priority 3: Point-to-point link layer destination
        addCandidate(tunnel.linkLayerDestinationIP?.v4?.host, mask: "255.255.255.255")

        return candidates
    }
}
