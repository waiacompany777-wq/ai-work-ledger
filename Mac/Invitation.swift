import SwiftUI
import AppKit
import Darwin

struct Invitation {
    private static func privateHost(_ address: in_addr) -> String? {
        withUnsafeBytes(of: address.s_addr) { bytes -> String? in
            let a = bytes[0]
            let b = bytes[1]
            guard a == 10 ||
                    (a == 172 && (16...31).contains(b)) ||
                    (a == 192 && b == 168) ||
                    (a == 100 && (64...127).contains(b))
            else { return nil }

            return "\(a).\(b).\(bytes[2]).\(bytes[3])"
        }
    }

    static func codes(port: UInt16) -> [String] {
        guard port != 0 else { return [] }

        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(first) }

        var hosts = Set<String>()
        var cursor = head
        let active = UInt32(IFF_UP | IFF_RUNNING)

        while let current = cursor {
            let interface = current.pointee
            cursor = interface.ifa_next

            guard interface.ifa_flags & active == active,
                  interface.ifa_flags & UInt32(IFF_LOOPBACK) == 0,
                  let address = interface.ifa_addr,
                  Int32(address.pointee.sa_family) == AF_INET,
                  Int(address.pointee.sa_len) >= MemoryLayout<sockaddr_in>.size
            else { continue }

            let ipv4 = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                $0.pointee.sin_addr
            }
            if let host = privateHost(ipv4) {
                hosts.insert(host)
            }
        }

        return hosts.sorted().map { "AWL1 \($0) \(port)" }
    }

    static func parse(_ text: String) -> (String, UInt16)? {
        guard text.utf8.prefix(27).count <= 26 else { return nil }

        let parts = text.split(separator: " ", omittingEmptySubsequences: false)
        guard parts.count == 3,
              parts[0] == "AWL1",
              let port = UInt16(parts[2]),
              port != 0,
              String(port) == parts[2]
        else { return nil }

        let host = String(parts[1])
        var address = in_addr()
        guard host.withCString({ inet_pton(AF_INET, $0, &address) }) == 1,
              privateHost(address) == host
        else { return nil }

        return (host, port)
    }
}

struct InviteCopy: View {
    let port: UInt16
    @State private var copied: String?

    var body: some View {
        let codes = Invitation.codes(port: port)

        VStack(alignment: .leading, spacing: 8) {
            Text("초대 코드 보내기")
                .font(.headline)

            Text("상대와 같은 네트워크에서 사용하는 주소의 코드를 복사해 보내세요.")
                .font(.callout)

            if codes.isEmpty {
                Text("현재 사용할 수 있는 초대 코드가 없습니다.")
                    .foregroundStyle(.secondary)
            }

            ForEach(codes, id: \.self) { code in
                HStack {
                    Text(verbatim: code)
                        .font(.system(.body, design: .monospaced))
                        .textSelection(.enabled)

                    Spacer()

                    Button(copied == code ? "복사됨" : "복사") {
                        let pasteboard = NSPasteboard.general
                        pasteboard.clearContents()
                        copied = pasteboard.setString(code, forType: .string)
                            ? code : nil
                    }
                }
            }

            Text("코드에는 이 Mac의 사설 주소 또는 가상망 등에서 쓰는 공유 주소와 포트가 들어 있습니다. 연결할 상대에게만 공유하세요.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}

struct InviteJoin: View {
    let dial: (String, UInt16) -> Void
    @State private var text = ""

    var body: some View {
        let parsed = Invitation.parse(text)

        VStack(alignment: .leading, spacing: 8) {
            Text("초대 코드로 연결하기")
                .font(.headline)

            HStack {
                TextField("받은 초대 코드를 붙여넣으세요", text: $text)
                    .textFieldStyle(.roundedBorder)

                Button("연결") {
                    guard let (host, port) = Invitation.parse(text) else { return }
                    dial(host, port)
                }
                .disabled(parsed == nil)
            }

            if !text.isEmpty && parsed == nil {
                Text("올바른 초대 코드인지 확인하세요. AWL1, 주소, 포트를 공백 하나씩으로 구분하세요.")
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            Text("초대 코드만으로는 상대를 확인할 수 없습니다. 연결을 승인하기 전에 양쪽 화면의 확인 번호 전체가 같은지 상대와 직접 확인하세요.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}
