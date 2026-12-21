import SwiftUI
import AppKit

@MainActor
struct CoinPanel: View {
    @State private var engine = Engine()
    @State private var address = ""
    @State private var file: URL?
    @State private var snapshot: [String: String]?
    @State private var busy = false
    @State private var message: String?

    private var validAddress: Bool {
        address.utf8.count == 40 && isHex(address)
    }

    private func isHex(_ value: String) -> Bool {
        value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    var body: some View {
        DisclosureGroup("코인 잔액 조회") {
            VStack(alignment: .leading, spacing: 10) {
                Text("별도의 로컬 시험 기록을 읽습니다. 최신 잔액과 다를 수 있습니다.")
                Text("누적 보상에는 수수료가 포함됩니다. 송금 기능은 없으며 개인 키를 입력하지 마세요.")
                Text("파일 경로와 주소는 상대방에게 공유되지 않습니다.")
                    .foregroundStyle(.secondary)
                HStack {
                    Button("기록 파일 선택") {
                        let panel = NSOpenPanel()
                        panel.canChooseDirectories = false
                        panel.canChooseFiles = true
                        panel.allowsMultipleSelection = false
                        if panel.runModal() == .OK {
                            file = panel.url
                            clear()
                        }
                    }
                    Text(file?.lastPathComponent ?? "선택한 파일 없음").lineLimit(1)
                }
                .disabled(busy)
                TextField("주소 입력 (소문자 16진수 40자)", text: $address)
                    .textFieldStyle(.roundedBorder)
                    .disabled(busy)
                    .onChange(of: address) { _, _ in clear() }
                HStack {
                    Button("잔액 조회") {
                        guard let file, validAddress, !busy else { return }
                        clear()
                        busy = true
                        Task { await load(file, address) }
                    }
                    .disabled(busy || file == nil || !validAddress)
                    if busy { ProgressView().controlSize(.small) }
                }
                if let message { Text(message).foregroundStyle(.red) }
                if let snapshot {
                    Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 7) {
                        row("주소", snapshot["address"])
                        row("블록 높이", snapshot["height"])
                        row("마지막 블록", snapshot["tip"])
                        row("최초 블록", snapshot["genesis"])
                        row("잔액", snapshot["balance"])
                        row("누적 보상", snapshot["rewards"])
                    }
                    .textSelection(.enabled)
                }
            }
            .padding(.vertical, 8)
        }
    }

    private func row(_ title: String, _ value: String?) -> some View {
        GridRow {
            Text(title).foregroundStyle(.secondary)
            Text(verbatim: value ?? "").font(.system(.body, design: .monospaced))
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func clear() { snapshot = nil; message = nil }

    private func load(_ url: URL, _ requested: String) async {
        defer { busy = false }
        do {
            let result = try await engine.request(["op": "coin", "path": url.path, "address": requested])
            guard let fields = result as? [String: String], fields.count == 6,
                  fields["address"] == requested,
                  ["tip", "genesis"].allSatisfy({ key in
                      guard let s = fields[key] else { return false }
                      return s.utf8.count == 64 && isHex(s)
                  }),
                  ["height", "balance", "rewards"].allSatisfy({ key in
                      guard let s = fields[key] else { return false }
                      return !s.isEmpty && s.utf8.allSatisfy { (48...57).contains($0) }
                  }) else { throw Problem("조회 결과 형식이 올바르지 않습니다.") }
            if file == url && address == requested { snapshot = fields }
        } catch { message = "조회에 실패했습니다. 기록 파일과 주소를 확인하세요." }
    }
}
