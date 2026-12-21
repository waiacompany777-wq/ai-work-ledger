import Foundation

struct Problem: Error { init(_ s: String) {} }

@main struct Test {
    static func invite(_ octets: [Int], _ port: Int) -> String {
        let host = octets.map { String($0) }.joined(separator: ".")
        return "AWL1 \(host) \(port)"
    }

    static func main() throws {
        let x = invite([192, 168, 1, 2], 8999)
        precondition(Invitation.parse(x)?.1 == 8999)
        for y in [
            x + " ", x + "\n", x + "\u{0}",
            invite([127, 0, 0, 1], 3), invite([8, 8, 8, 8], 42),
            invite([10, 1, 2, 3], 65536), invite([10, 1, 2, 3], 0),
            invite([100, 128, 0, 1], 8)
        ] {
            precondition(Invitation.parse(y) == nil)
        }

        let m = try movementSnapshot("6\r\n-1\r\n", unit: "개")
        precondition(m == "item 개 2 1:6 2:-1")
        for y in ["6\n\n1", "6.7", "6\n-0", "1000000001", "6\n+1", "6\n01"] {
            precondition((try? movementSnapshot(y, unit: "g")) == nil)
        }

        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try! fm.removeItem(at: dir) }
        let file = dir.appendingPathComponent("sample.txt")
        try Data("인수인계 자료\n".utf8).write(to: file)
        precondition((try? fileSnapshot([file])) != nil)
        precondition((try? fileSnapshot([file, file])) == nil)
        precondition((try? fileSnapshot([dir])) == nil)
        precondition((try? fileSnapshot([dir.appendingPathComponent("missing.txt")])) == nil)

        let a = "담당자에게 연락하세요."
        let b = "접근 권한을 확인하세요."
        let d = "새 담당자에게 먼저 연락하세요."
        let text = "AB|3|업무 인수인계|A:-:\(a)|B:-:\(b)|C:-:일정을 기록하세요."
        func check(_ source: String, _ choice: String, _ expected: [(String, String)]) {
            guard let result = Brief.render(source, choice) else {
                preconditionFailure("렌더링 실패")
            }
            let lines = result.components(separatedBy: "\n")
            precondition(lines.count == 2)
            for (line, pair) in zip(lines, expected) {
                precondition(line.contains(pair.0) && line.contains(pair.1))
            }
        }
        check(text, "AB", [("A", a), ("B", b)])
        check(text, "final-BA", [("B", b), ("A", a)])
        check(text + "|D:A:\(d)", "final-DB", [("D", d), ("B", b)])
        for choice in ["", "HOLD", "A", "ABC", "AZ", "AH", "final-A", "final-ZA"] {
            precondition(Brief.render(text, choice) == nil)
        }
        precondition(Brief.render("", "AB") == nil)
        print("invite 9 movement 7 files 4 render 12 PASS")
    }
}
