// Merges the documents that TestSameAsSwift sends, one JSON object a line,
// with SnakeKit's own SyncMerge. swift.sh puts this in a package with it.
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
    var kind: String, name = "", copy = ""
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
    default: Said(kind: "other")
    }
}

let encoder = JSONEncoder()
while let line = readLine() {
    let c = try JSONDecoder().decode(Case.self, from: Data(line.utf8))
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
    print(String(decoding: try encoder.encode(Answer(doc: d, notices: m.notices.map(said), copies: m.copies, twins: twins)), as: UTF8.self))
    fflush(stdout)
}
