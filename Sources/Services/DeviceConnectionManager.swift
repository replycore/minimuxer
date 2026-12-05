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

    /// Last loopback-peer derivation outcome, for diagnostics: whether
    /// route-table derivation found no candidates and the 10.7.0.1
    /// fallback ran, and whether any fallback probe succeeded.
    var fallbackAttempted = false
    var fallbackReachable = false

    /// Last loopback peer that probed reachable, remembered across
    /// refreshes so a transient derivation failure does not start
    /// from zero: the next derivation re-probes it before reporting
    /// no peer. All three are set together, only on a successful
    /// probe. (needs proper testing)
    var lastKnownGoodPeerIp: String?
    var lastKnownGoodPeerMask: String?
    var lastKnownGoodTunnel: TunnelNetInfo?

    /// Consecutive refreshes in which no loopback peer probed
    /// reachable (derived, override, or remote). Reset to 0 on any
    /// success. The endpoint is only cleared once this reaches
    /// peerFailureClearThreshold, so a single transient probe miss
    /// cannot wipe a working endpoint.
    var consecutivePeerFailures = 0

    /// Endpoint-clear threshold: the endpoint survives a full
    /// readiness retry cycle of failed refreshes and is only
    /// cleared when the peer stays unreachable across several
    /// consecutive refreshes.
    static let peerFailureClearThreshold = 5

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

    /// Effective loopback peer from the last refresh, without
    /// re-scanning or re-probing: the override when one is set and
    /// reachable, otherwise the derived peer when reachable (or the
    /// remote server IP when reachable). Used to decide whether a
    /// no-change refresh still needs to touch the endpoint.
    func currentEffectivePeerIp() -> String? {
        switch getPreferredConnectionMode() {
            case .notConfigured:
                return nil
            case .localVPN:
                if let overridePeerIp, !overridePeerIp.isEmpty {
                    return isOverridePeerIpReachable ? overridePeerIp : nil
                }
                return isDerivedPeerIpReachable ? derivedPeerIp : nil
            case .remoteServer:
                return isRemoteServerIpReachable ? remoteServerIp : nil
        }
    }

    /// Probe window for deriving the loopback peer and for the
    /// readiness/endpoint probes. The first response can be slow
    /// under cellular, so this is longer than the shared default
    /// probe timeout (250 ms). It is a floor, not a replacement:
    /// the user-facing probe-timeout setting keeps its semantics
    /// and a larger user value still wins.
    static let derivationProbeTimeoutMs = 2000

    private func tcpProbe(_ ip: String?, timeoutMs: Int? = nil) async -> Bool {
        guard let ip, !ip.isEmpty else {
            debugLog("[minimuxer] [iface] tcpProbe skipped — IP is nil or empty")
            return false
        }
        let timeout = timeoutMs ?? deviceProbeTimeout
        let currentProtocol = gateway.pairingFileType
        let currentPort = gateway.servicePort
        var reachable = NetworkUtils.testTCP(ip: ip, port: currentPort, timeoutMs: timeout)

        if !reachable, let resolver = connectionConfigCache?.resolveServicePort {
            let current = ServicePort(protocolType: currentProtocol, port: currentPort)
            let resolved = await resolver(current)

            if resolved.port != currentPort {
                // retry probe after resolving new target port
                let newPortReachable = NetworkUtils.testTCP(ip: ip, port: resolved.port, timeoutMs: timeout)
                if newPortReachable {
                    gateway.setPort(resolved.port, for: currentProtocol)
                    reachable = true
                }
            }
        }
        debugLog("[minimuxer] [iface] tcpProbe \(ip):\(gateway.servicePort) (protocol: .\(gateway.pairingFileType)) -> \(reachable ? "reachable" : "unreachable")")
        return reachable
    }

    /// Derivation probe: a longer window than the default probe, with
    /// one retry. The loopback's first response under cellular can be
    /// slow to arrive (tunnel wake-up), and a single short probe
    /// reports the peer as unreachable even though the daemon is
    /// listening. (needs proper testing)
    private func derivationTcpProbe(_ ip: String?) async -> Bool {
        guard let ip, !ip.isEmpty else { return false }
        if await tcpProbe(ip, timeoutMs: Self.derivationProbeTimeoutMs) { return true }
        return await tcpProbe(ip, timeoutMs: Self.derivationProbeTimeoutMs)
    }

    @discardableResult
    func refresh(quietScan: Bool = false) async -> Bool {
        let connectionMode = getPreferredConnectionMode()
        defer { lastConnectionMode = connectionMode }

        switch connectionMode {
            case .notConfigured:
                debugLog("[minimuxer] [iface] connection mode not configured. skipping refresh...")
                return false
            
            case .localVPN:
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
                vpnIface = resolvedTunnel
                reportedPeerIp = resolvedTunnel?.linkLayerDestinationIP?.v4?.host
                derivedPeerIp = candidatePeer?.ip
                derivedPeerSubnetMask = candidatePeer?.mask
                isDerivedPeerIpReachable = isDerivedReachable

                let rawOverrideIp = connectionConfigCache?.getOverrideTunnelPeerIp()
                overridePeerIp = (rawOverrideIp?.isEmpty ?? true) ? nil : rawOverrideIp
                // Same 2s + retry window as derivation: the first
                // response under cellular is often slower than the
                // 250ms default, and a short probe here would clear
                // a working override peer.
                isOverridePeerIpReachable = await derivationTcpProbe(overridePeerIp)

                // Track consecutive failures and remember the last
                // reachable peer: a single transient miss must not
                // clear the endpoint, and the next derivation must
                // not start from zero. (needs proper testing)
                if isDerivedPeerIpReachable || isOverridePeerIpReachable {
                    consecutivePeerFailures = 0
                } else {
                    consecutivePeerFailures += 1
                }
                if isDerivedReachable, let candidatePeer {
                    lastKnownGoodPeerIp = candidatePeer.ip
                    lastKnownGoodPeerMask = candidatePeer.mask
                    lastKnownGoodTunnel = resolvedTunnel
                }
            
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
                // Same 2s + retry window as derivation (see override
                // probe above): the first response under cellular is
                // often slower than the 250ms default.
                let reachable = await derivationTcpProbe(serverIp)
                // Same consecutive-failure accounting as localVPN:
                // a single transient miss must not clear the endpoint.
                consecutivePeerFailures = reachable ? 0 : consecutivePeerFailures + 1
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
                !$0.interfaceAddresses.v6.contains { address in !isLinkLocalIPv6(address) }
            }
            .sorted { $0.name < $1.name }
    }

    /// Every utun interface that is up, sorted by name, with no
    /// address requirement. 10.7.0.1 is a fixed loopback address and
    /// does not depend on the utun's own addresses, so the fallback
    /// anchor must not be gated on IPv4 (unlike auto-derivation,
    /// which still needs it — see resolveCandidateTunnels).
    static func utunTunnels(from interfaces: Set<NetInfo>) -> [TunnelNetInfo] {
        interfaces
            .compactMap { $0 as? TunnelNetInfo }
            .filter { $0.tunnelType == .utun && $0.isUp }
            .sorted { $0.name < $1.name }
    }

    /// First utun interface that is up, regardless of its addresses.
    /// Used only as the anchor for the 10.7.0.1 fallback when
    /// route-table derivation yields no candidates at all.
    static func firstUtunTunnel(from interfaces: Set<NetInfo>) -> TunnelNetInfo? {
        utunTunnels(from: interfaces).first
    }

    private static func isLinkLocalIPv6(_ address: String) -> Bool {
        address.lowercased().hasPrefix("fe80:")
    }

    static func resolveCandidatePeers(from interfaces: Set<NetInfo>) -> [CandidatePeer] {
        resolveCandidateTunnels(from: interfaces).flatMap { resolveCandidatePeers(for: $0) }
    }

    private func resolveLocalVPNTunnel(from interfaces: Set<NetInfo>) async -> (tunnel: TunnelNetInfo?, candidatePeer: CandidatePeer?, isReachable: Bool) {
        fallbackAttempted = false
        fallbackReachable = false

        // pick all candidate peer ips
        let candidates = Self.resolveCandidatePeers(from: interfaces)
        if !candidates.isEmpty {
            // parallelized tcp service port probing on all candidate ips
            let resolved = await withTaskGroup(of: CandidatePeer?.self, returning: CandidatePeer?.self) { group in
                for candidate in candidates {
                    group.addTask { await self.derivationTcpProbe(candidate.ip) ? candidate : nil }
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
            // All route-derived candidates failed to answer. Do not
            // give up yet: the loopback peer may still be reachable
            // (transient probe miss) — fall through to the
            // last-known-good peer and the 10.7.0.1 fallback below
            // instead of reporting no peer.
            debugLog("[minimuxer] [iface] all derived peer candidates failed to answer — trying last-known-good peer and 10.7.0.1 fallback")
        }

        let fallbackTunnels = Self.utunTunnels(from: interfaces)

        // Last-known-good peer: the peer that probed reachable most
        // recently. A transient derivation failure must not start
        // from zero. Skipped when it is 10.7.0.1 and the fallback
        // below will probe that same address anyway, and when it
        // was already probed (and failed) as a candidate above.
        // (needs proper testing)
        if let lastIp = lastKnownGoodPeerIp, !lastIp.isEmpty,
           !candidates.contains(where: { $0.ip == lastIp }),
           !(lastIp == "10.7.0.1" && !fallbackTunnels.isEmpty) {
            if await derivationTcpProbe(lastIp) {
                if let anchor = Self.firstUtunTunnel(from: interfaces) ?? lastKnownGoodTunnel {
                    debugLog("[minimuxer] [iface] last-known-good peer \(lastIp) answered — reusing it on \(anchor.name)")
                    return (anchor, CandidatePeer(tunnel: anchor, ip: lastIp, mask: lastKnownGoodPeerMask), true)
                }
            }
        }

        // Fallback: when the route table yields no peer candidate (or
        // none answers) but a utun tunnel is up, the loopback peer is
        // 10.7.0.1 by convention. Probe it directly instead of
        // reporting the tunnel as missing. With several utun
        // interfaces, try each in name order until one answers.
        if !fallbackTunnels.isEmpty {
            fallbackAttempted = true
            for tunnel in fallbackTunnels {
                let candidate = CandidatePeer(tunnel: tunnel, ip: "10.7.0.1", mask: "255.255.255.255")
                debugLog("[minimuxer] [iface] falling back to 10.7.0.1 on \(tunnel.name)")
                if await derivationTcpProbe(candidate.ip) {
                    fallbackReachable = true
                    return (tunnel, candidate, true)
                }
            }
        }
        return (nil, nil, false)
    }

    private static func isValidCandidatePeer(_ ip: String, for tunnel: TunnelNetInfo) -> Bool {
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

    private static func resolveCandidatePeers(for tunnel: TunnelNetInfo) -> [CandidatePeer] {
        var candidates: [CandidatePeer] = []
        var seen = Set<String>()

        func addCandidate(_ ip: String?, mask: String?) {
            guard let ip = ip, isValidCandidatePeer(ip, for: tunnel), !seen.contains(ip) else { return }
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
