import Foundation

/// Conservative parser for ordering metadata; any unresolved earlier permit or
/// opaque conditional quick anchor refuses activation. Never changes an anchor.
enum PFCoexistenceEvidence {
    struct Refusal: LocalizedError { let reason: String; var errorDescription: String? { reason } }
    static let own = "com.apple/000.TailscaleRouteDenyOnly"
    typealias Read = ([String]) throws -> String
    static func lines(_ text: String) -> [String] {
        text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in:.whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
    }
    private static func words(_ line: String) -> [String] { line.split(whereSeparator: \.isWhitespace).map(String.init) }
    private static func safePath(_ p: String) -> Bool {
        !p.isEmpty && p.split(separator:"/").allSatisfy { part in
            !part.isEmpty && part.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0=="." || $0=="_" || $0=="-") }
        } && !p.contains("..")
    }
    static func children(_ scope: String, read: Read) throws -> [String] {
        var out: [String] = []
        for line in lines(try read(["-a",scope,"-s","Anchors"])) {
            let full = line.hasPrefix(scope + "/") ? line : scope + "/" + line
            guard safePath(full), full.hasPrefix(scope + "/"),
                  !full.dropFirst(scope.count+1).contains("/") else {
                throw Refusal(reason:"无法识别 PF 子锚目录结构")
            }
            out.append(full)
        }
        guard Set(out).count == out.count else { throw Refusal(reason:"重复子锚记录") }
        return out.sorted()
    }
    private static func anchorName(_ line: String) -> String? {
        guard line.hasPrefix("anchor \""), let end = line.dropFirst(8).firstIndex(of:"\"") else { return nil }
        return String(line[line.index(line.startIndex,offsetBy:8)..<end])
    }
    /// Staging descendants are intended to be unreachable until the root pointer
    /// is replaced. Refuse external anchor aliases into our project subtree,
    /// parent traversal, opaque names, and unbounded inventory. This is still
    /// a snapshot, not a lock on concurrent third-party PF changes.
    static func verifyProjectIsolation(read: Read) throws {
        var count=0
        func inspect(_ rules:[String],_ scope:String?) throws {
            for line in rules where line.hasPrefix("anchor ") {
                guard let name=anchorName(line) else { throw Refusal(reason:"外部锚引用无法识别") }
                let wildcard=name.hasSuffix("/*")
                let raw=wildcard ? String(name.dropLast(2)) : name
                guard !raw.hasPrefix("/"),safePath(raw) else { throw Refusal(reason:"外部锚相对引用无法安全核对") }
                let target=scope.map{$0+"/"+raw} ?? raw
                // A wildcard listing com.apple's direct children is intentional;
                // an explicit alias into our private subtree is not.
                guard target != own,!target.hasPrefix(own+"/") else { throw Refusal(reason:"外部锚显式引用本项目暂存范围") }
            }
        }
        func visit(_ scope:String,_ depth:Int) throws {
            if scope==own { return } // audited separately by the exact pointer and generation verifier
            guard depth<=16,count<256 else { throw Refusal(reason:"外部锚范围过深或过大") }
            count+=1
            try inspect(lines(try read(["-a",scope,"-sr"])),scope)
            for child in try children(scope,read:read) { try visit(child,depth+1) }
        }
        try inspect(lines(try read(["-sr"])),nil)
        let top=lines(try read(["-s","Anchors"]))
        guard top.contains("com.apple"),Set(top).count==top.count,top.allSatisfy({safePath($0) && !$0.contains("/")}) else { throw Refusal(reason:"外部顶层锚目录无法核对") }
        for scope in top { try visit(scope,0) }
    }
    // Darwin's stock root normalization anchor is a scrub-stage reference, not
    // a filter pass. The 13:55 report confirmed its action category only; the
    // real verifier checks the exact standard spelling on every actual read.
    // No arbitrary scrub rules, quick options, predicates, other names, nested
    // references, or parent paths are treated as a safe normalization exception.
    private static let standardAppleNormalization:Set<String> = [
        "scrub-anchor \"com.apple/*\" all", "scrub-anchor \"com.apple/*\"",
        // How pfctl prints the stock /etc/pf.conf line; it reassembles, it never permits.
        "scrub-anchor \"com.apple/*\" all fragment reassemble"
    ]
    static func verify(read: Read) throws {
        let main = lines(try read(["-sr"]))
        let parents = main.indices.filter { ["anchor \"com.apple/*\" all","anchor \"com.apple/*\""].contains(main[$0]) }
        guard parents.count == 1, let parent = parents.first else {
            throw Refusal(reason:"未验证唯一可达的无条件 Apple wildcard；不重写系统主规则")
        }
        let prefix=Array(main.prefix(upTo:parent))
        guard prefix.filter({standardAppleNormalization.contains($0)}).count<=1 else {
            throw Refusal(reason:"根归一化引用重复，无法核对标准 Apple 结构")
        }
        var visiting = Set<String>(), count = 0
        func walk(_ scope: String, _ depth: Int) throws {
            guard depth <= 16, count < 256, visiting.insert(scope).inserted else {
                throw Refusal(reason:"先行嵌套锚未知或递归，拒绝")
            }
            defer { visiting.remove(scope) }; count += 1
            try inspect(lines(try read(["-a",scope,"-sr"])), parent: scope, depth: depth)
        }
        func inspect(_ rules: [String], parent: String?, depth: Int) throws {
            for line in rules {
                if parent == nil && standardAppleNormalization.contains(line) { continue }
                let w = words(line)
                if w.first == "block" { continue } // an earlier denial never creates permission
                if w.first == "pass" {
                    guard !w.contains("quick") else { throw Refusal(reason:"存在经过项目之前的 quick pass，无法保证否决可达") }
                    continue // nonterminal pass remains subject to our later quick block
                }
                guard w.first == "anchor", !w.contains("quick"), let name = anchorName(line) else {
                    throw Refusal(reason:"先行 PF 规则/quick 锚无法安全分类")
                }
                let wildcard = name.hasSuffix("/*")
                let raw = wildcard ? String(name.dropLast(2)) : name
                let full = parent.map { $0 + "/" + raw } ?? raw
                guard safePath(full), full != own else { throw Refusal(reason:"先行锚名称或重入无法核对") }
                if wildcard {
                    for child in try children(full,read:read) { try walk(child,depth+1) }
                } else { try walk(full,depth+1) }
            }
        }
        try inspect(prefix,parent:nil,depth:0)
        for child in try children("com.apple",read:read) where child < own { try walk(child,1) }
        // NAT/rdr pass can bypass the filter evaluation entirely. Do not infer
        // packet-level coverage from a filter-anchor proof if translation permits bypass.
        let translations = lines(try read(["-a","*","-sn"]))
        guard !translations.contains(where:{ words($0).contains("pass") }) else {
            throw Refusal(reason:"发现可能绕过过滤规则的 NAT/rdr pass")
        }
    }
}
