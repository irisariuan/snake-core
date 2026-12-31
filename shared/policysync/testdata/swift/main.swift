// Merges the documents that TestSameAsSwift sends, one JSON object a line,
// with SnakeKit's own SyncMerge, and does the rounds of TestRoundsAsSwift with
// its SyncRound. swift.sh puts this in a package with it.
import Foundation
@testable import SnakeKit

struct Case: Decodable {
    var base: SyncValue?
    var mine, theirs: SyncValue
    var on: [String]
    var runs: [String: [String]]
    var home: String?
    var switches: Bool
}

struct Said: Encodable {
    var kind: String
    var name: String? = nil, copy: String? = nil, names: [String]? = nil
}

struct Answer: Encodable {
    var doc: SyncDoc
    var notices: [Said]
    var copies: [String: String]
    var twins: [String: String]
}

func doc(_ v: SyncValue) throws -> SyncDoc { try SyncDoc.read(JSONEncoder().encode(v)) }

func said(_ n: SyncNotice) -> Said {
    switch n {
    case .policyTwice(let name, let copy): Said(kind: "policy_twice", name: name, copy: copy)
    case .listTwice(let name, let copy): Said(kind: "list_twice", name: name, copy: copy)
    case .extensionTwice(let name, let copy): Said(kind: "extension_twice", name: name, copy: copy)
    case .folder(let name): Said(kind: "folder", name: name)
    case .exit(let name): Said(kind: "exit", name: name)
    case .defaults: Said(kind: "defaults")
    case .order: Said(kind: "order")
    case .defaultProfileDeleted(let name): Said(kind: "default_profile_deleted", name: name)
    case .tunnel(let name): Said(kind: "tunnel", name: name)
    case .tunnelApart(let name): Said(kind: "tunnel_apart", name: name)
    case .rulesKept(let name, let copy): Said(kind: "rules_kept", name: name, copy: copy)
    case .rulesApart(let name, let copy): Said(kind: "rules_apart", name: name, copy: copy)
    case .listKept(let name, let copy): Said(kind: "list_kept", name: name, copy: copy)
    case .arrivedOff(let names): Said(kind: "arrived_off", names: names)
    case .tunnelsRemoved: Said(kind: "other")
    }
}


/// One round of a made-up device. What it remembers stays here between them.
struct RoundCase: Decodable {
    struct Item: Codable { var kind, name: String }
    /// Forgets all devices.
    var first: Bool?
    var device: Int
    var step: Int
    var config: ClientConfig
    var cloud: SyncValue?
    var wished: [String]?
    var shares: [String: PolicyTunnels]?
    var ownSwitches, ownDNS: Bool?
    var removing, taking, staying: [Item]?
    /// The switch for the tunnels: "on" or "off".
    var vault: String?
    var key: String?
    /// The keys that this device has.
    var keys: [String]?
    /// Tunnels that are saved for all, where that changed.
    var saved: [String]?
    /// Tunnels of this device for some of the document that it lacks.
    var picks: [String: String]?
    /// What holds after the round before: "pulled", "done" or nothing.
    var keep: String?

    enum CodingKeys: String, CodingKey {
        case first, device, step, config, cloud, wished, saved, shares, removing, taking, staying, vault, key, keys, picks, keep
        case ownSwitches = "own_switches"
        case ownDNS = "own_dns"
    }
}

extension RoundCase.Item {
    var item: SyncedItem {
        switch kind {
        case "policy": .policy(name)
        case "profile": .profile(name)
        case "folder": .folder(name)
        case "list": .list(name)
        case "mitm_list": .mitmList(name)
        case "extension": .script(name)
        default: .exit(name)
        }
    }

    init(_ i: SyncedItem) {
        switch i {
        case .policy(let n): self.init(kind: "policy", name: n)
        case .profile(let n): self.init(kind: "profile", name: n)
        case .folder(let n): self.init(kind: "folder", name: n)
        case .list(let n): self.init(kind: "list", name: n)
        case .mitmList(let n): self.init(kind: "mitm_list", name: n)
        case .script(let n): self.init(kind: "extension", name: n)
        case .exit(let n): self.init(kind: "exit", name: n)
        }
    }
}

/// JSON with the keys in the order of their bytes, as Go writes it: with
/// sortedKeys, Foundation puts n8 before n15 on Linux.
func sorted(_ any: Any) throws -> String {
    if let o = any as? [String: Any] {
        return "{" + (try o.keys.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) }.map { try sorted($0) + ":" + sorted(o[$0]!) }.joined(separator: ",")) + "}"
    }
    if let a = any as? [Any] { return "[" + (try a.map(sorted).joined(separator: ",")) + "]" }
    return String(decoding: try JSONSerialization.data(withJSONObject: any, options: [.fragmentsAllowed, .withoutEscapingSlashes]), as: UTF8.self)
}

/// Seals nothing, and always the same way.
struct OpenSafe: SyncSafe {
    var keys: [String]

    func open(_ sealed: SealedVault, about: String) throws -> Data {
        guard keys.contains(sealed.key) else { throw SafeError.noKey }
        return sealed.data
    }

    func seal(_ data: Data, with key: String?, about: String) throws -> SealedVault {
        guard let k = key ?? keys.first, keys.contains(k) else { throw SafeError.noKey }
        // In one order.
        guard var o = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw SafeError.noKey }
        o["gone"] = (o["gone"] as? [String])?.sorted()
        return SealedVault(key: k, data: Data(try sorted(o).utf8))
    }
}

struct KeptVault: Encodable {
    var vault: String, shared, own: [String: String], last: SealedVault?, gone: [String], seen, fresh: Bool, sent: [KeptVault]

    init(_ v: VaultState) {
        (vault, shared, own, last, gone, seen, fresh) = (v.vault, v.shared, v.own, v.last, (v.gone ?? []).sorted(), v.seen, v.fresh)
        sent = v.sent.map(KeptVault.init)
    }
}

struct Kept: Encodable {
    struct Local: Encodable {
        var policies, profiles, folders, lists, mitm, extensions, exits: [SyncFields], dns: SyncFields, home: String, routers: [String]
    }
    var base: SyncDoc?, local: Local, links, picked: [String: String], vault: KeptVault?, saved: [String], device: String
    var own: [String: [String]], here: [RoundCase.Item], lent: [String: [String]], held: [String: HeldPolicy]

    init(_ s: SyncState) {
        base = s.base
        let l = s.local
        local = Local(policies: l.policies, profiles: l.profiles, folders: l.folders, lists: l.lists, mitm: l.mitmLists, extensions: l.extensions, exits: l.exits,
                      dns: l.dns ?? [:], home: l.defaultProfile ?? "", routers: l.routers.sorted())
        (links, picked, vault, saved, device) = (s.links, s.picked, s.vault.map(KeptVault.init), (s.saved ?? []).sorted(), s.device ?? "")
        own = [:]
        for (i, all) in s.own where !all.isEmpty { if case .exit(let u) = i { own[u] = all.sorted() } }
        here = (s.here ?? []).map(RoundCase.Item.init).sorted { ($0.kind, $0.name) < ($1.kind, $1.name) }
        lent = (s.lent ?? [:]).mapValues { $0.sorted() }
        held = s.held ?? [:]
    }
}

struct RoundAnswer: Encodable {
    var error: String?
    var config: ClientConfig?
    var doc: SyncDoc?
    var uploads: Bool?
    var notices: [Said]?
    var shares: [String: PolicyTunnels]?
    var problem: Bool?
    var pulled, done: Kept?
}

nonisolated(unsafe) var states: [Int: SyncState] = [:]
nonisolated(unsafe) var last: [Int: SyncRound] = [:]

func round(_ c: RoundCase) throws -> RoundAnswer {
    if c.first == true { (states, last) = ([:], [:]) }
    if let r = last[c.device] {
        if c.keep == "pulled" { states[c.device] = r.pulled }
        if c.keep == "done" { states[c.device] = r.done }
    }
    var s = states[c.device] ?? SyncState()
    if s.saved == nil { s.saved = [] }
    if c.vault == "on" {
        s.vault = VaultState()
        s.vault?.fresh = true
    } else if c.vault == "off" {
        s.vault = nil
        s.saved = []
    }
    if let all = c.saved { s.saved = Set(all) }
    for (ref, id) in c.picks ?? [:] { (s.links[ref], s.picked[ref]) = (id, id) }
    states[c.device] = s
    if let stay = c.staying { s.here = (s.here ?? []).union(stay.map(\.item)) }
    var n = 0
    do {
        let r = try SyncRound(c.config, state: s, cloud: try c.cloud.map(doc), wished: Set(c.wished ?? []), shares: c.shares ?? [:],
                              switches: c.ownSwitches != true, dns: c.ownDNS != true, removing: Set((c.removing ?? []).map(\.item)),
                              taking: Set((c.taking ?? []).map(\.item)), key: c.key, safe: OpenSafe(keys: c.keys ?? [])) {
            n += 1
            return "n\(c.step)-\(n)"
        }
        last[c.device] = r
        return RoundAnswer(config: r.config, doc: r.doc, uploads: r.uploads, notices: r.notices.map(said), shares: r.shares, problem: r.vaultProblem != nil,
                           pulled: Kept(r.pulled), done: Kept(r.done))
    } catch {
        last[c.device] = nil
        return RoundAnswer(error: "\(error)")
    }
}

func merge(_ c: Case) throws -> Answer {
    let base = try c.base.map(doc), mine = try doc(c.mine), theirs = try doc(c.theirs)
    var n = 0
    var m = SyncMerge(base: base, mine: mine, theirs: theirs, on: Set(c.on), runs: c.runs.mapValues(Set.init), home: c.home) {
        n += 1
        return "new-\(n)"
    }
    let d = m.doc()
    let twins = SyncMerge.twins(base: base, mine: mine, theirs: theirs, switches: c.switches) { u, refs in
        mine.exits.first { $0.text("uid") == u }?.texts("tunnels") == refs
    }
    return Answer(doc: d, notices: m.notices.map(said), copies: m.copies, twins: twins)
}

struct Kind: Decodable { var step: Int? }

let encoder = JSONEncoder()
while let line = readLine() {
    let data = Data(line.utf8), out: Data
    if try JSONDecoder().decode(Kind.self, from: data).step != nil {
        out = try encoder.encode(round(JSONDecoder().decode(RoundCase.self, from: data)))
    } else {
        out = try encoder.encode(merge(JSONDecoder().decode(Case.self, from: data)))
    }
    print(String(decoding: out, as: UTF8.self))
    fflush(stdout)
}
