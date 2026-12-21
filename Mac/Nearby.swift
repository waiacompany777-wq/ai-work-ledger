import Foundation
import SwiftUI
import Network

@MainActor
final class Nearby: ObservableObject {
    @Published var status: String = "연결 안 됨"
    @Published var names: [String] = []
    @Published var candidate: String = ""
    @Published var active: Bool = false
    @Published var running: Bool = false
    @Published var port: UInt16 = 0

    var onChange: (() -> Void)?

    private static let service = "_awleasy._tcp"
    private static let maxFrame = 14_000
    private static let maxPackets = 775
    private static let notice = "같은 상대와의 기존 업무도 전송됩니다."

    // Every wire field is a string. Each frame has an exact field set.
    private typealias Frame = [String: String]

    private struct Deadline {
        let end: ContinuousClock.Instant
        let message: String

        init(_ seconds: Int, _ message: String) {
            end = ContinuousClock().now.advanced(by: .seconds(seconds))
            self.message = message
        }

        var expired: Bool { ContinuousClock().now >= end }
    }

    private final class Session {
        let permit = LaunchPermit()
        let engine: Engine
        let me: String
        let pinned: String
        let nonce: String

        var listener: NWListener?
        var browser: NWBrowser?
        var endpoints: [String: NWEndpoint] = [:]
        var connection: NWConnection?
        var deadline: Task<Void, Never>?
        var phase = Deadline(120, "초대 또는 참여 시간이 지났습니다.")

        var started = false
        var contact = ""
        var remoteNonce = ""
        var pair = ""
        var issuing = false
        var proofSent = false
        var remoteProof: String?
        var verifying = false
        var authenticated = false

        var offered = Set<String>()
        var queue: [String] = []
        var sending = false
        var sentPackets = 0
        var receivedPackets = 0

        init(engine: Engine, me: String, peer: String, nonce: String) {
            self.engine = engine
            self.me = me
            self.pinned = peer
            self.nonce = nonce
        }
    }

    private var session: Session?

    init() {}

    private static func randomHex(_ count: Int) -> String {
        var generator = SystemRandomNumberGenerator()
        return (0..<count).map { _ in
            String(format: "%02x", UInt8.random(in: 0...255, using: &generator))
        }.joined()
    }

    private static func serviceName(_ name: String) -> Bool {
        name.utf8.count == 16 &&
        name.hasPrefix("AWL-") &&
        isHex(String(name.dropFirst(4)), length: 12)
    }

    private func begin(_ engine: Engine, _ me: String, _ peer: String) -> Session? {
        stop()
        guard isHex(me, length: 128),
              peer.isEmpty || (isHex(peer, length: 128) && peer != me) else {
            status = "내 연락처 또는 고정된 상대 연락처가 올바르지 않습니다."
            return nil
        }
        let s = Session(engine: engine, me: me, peer: peer, nonce: Self.randomHex(32))
        session = s
        running = true
        s.deadline = timer(s, s.phase)
        return s
    }

    func host(_ engine: Engine, me: String, peer: String) {
        guard let s = begin(engine, me, peer) else { return }
        let name = "AWL-" + Self.randomHex(6)

        do {
            let listener = try NWListener(using: .tcp, on: .any)
            s.listener = listener
            var service = NWListener.Service(name: name, type: Self.service)
            service.noAutoRename = true
            listener.service = service
            status = "초대 준비 중 · \(Self.notice)"

            listener.stateUpdateHandler = { [weak self, weak s, weak listener] state in
                Task { @MainActor in
                    guard let self, let s, let listener,
                          self.session === s, s.listener === listener,
                          s.connection == nil, self.inTime(s) else { return }
                    switch state {
                    case .ready:
                        guard let value = listener.port?.rawValue, value != 0 else {
                            self.fail(s, "초대 포트를 확인할 수 없습니다.")
                            return
                        }
                        self.port = value
                        self.status = "초대 대기 중 · \(name) · 포트 \(value) · \(Self.notice)"
                    case .waiting:
                        self.status = "초대 네트워크 대기 중 · \(Self.notice)"
                    case .failed, .cancelled:
                        self.fail(s, "초대를 시작할 수 없습니다. 네트워크와 로컬 네트워크 권한을 확인하세요.")
                    default:
                        break
                    }
                }
            }

            listener.newConnectionHandler = { [weak self, weak s, weak listener] connection in
                Task { @MainActor in
                    guard let self, let s, let listener,
                          self.session === s, s.listener === listener,
                          s.connection == nil else {
                        connection.cancel()
                        return
                    }
                    self.connect(s, connection)
                }
            }
            listener.start(queue: .main)
        } catch {
            fail(s, "초대 대기 연결을 만들 수 없습니다.")
        }
    }

    func browse(_ engine: Engine, me: String, peer: String) {
        guard let s = begin(engine, me, peer) else { return }
        let browser = NWBrowser(
            for: .bonjour(type: Self.service, domain: nil),
            using: .tcp
        )
        s.browser = browser
        status = "주변 초대 찾는 중 · \(Self.notice)"

        browser.stateUpdateHandler = { [weak self, weak s, weak browser] state in
            Task { @MainActor in
                guard let self, let s, let browser,
                      self.session === s, s.browser === browser,
                      s.connection == nil, self.inTime(s) else { return }
                switch state {
                case .waiting:
                    self.status = "주변 초대 네트워크 대기 중 · \(Self.notice)"
                case .failed, .cancelled:
                    self.fail(s, "주변 초대를 찾을 수 없습니다. 네트워크와 로컬 네트워크 권한을 확인하세요.")
                default:
                    break
                }
            }
        }

        browser.browseResultsChangedHandler = { [weak self, weak s, weak browser] results, _ in
            Task { @MainActor in
                guard let self, let s, let browser,
                      self.session === s, s.browser === browser,
                      s.connection == nil, self.inTime(s) else { return }

                var endpoints: [String: NWEndpoint] = [:]
                var ambiguous = Set<String>()
                for result in results {
                    guard case let .service(name, _, _, _) = result.endpoint,
                          Self.serviceName(name) else { continue }
                    if let previous = endpoints[name], previous != result.endpoint {
                        ambiguous.insert(name)
                    } else {
                        endpoints[name] = result.endpoint
                    }
                }
                for name in ambiguous { endpoints.removeValue(forKey: name) }
                s.endpoints = endpoints
                self.names = endpoints.keys.sorted()
                self.status = self.names.isEmpty
                    ? "주변 초대 찾는 중 · \(Self.notice)"
                    : "참여할 초대를 선택하세요. \(Self.notice)"
            }
        }
        browser.start(queue: .main)
    }

    func join(_ name: String) {
        guard let s = session, s.browser != nil, s.connection == nil,
              inTime(s) else { return }
        guard Self.serviceName(name), let endpoint = s.endpoints[name] else {
            status = "선택한 초대를 찾을 수 없습니다. 목록을 다시 확인하세요."
            return
        }
        connect(s, NWConnection(to: endpoint, using: .tcp))
    }

    func dial(_ engine: Engine, me: String, peer: String, host: String, port: UInt16) {
        guard let s = begin(engine, me, peer) else { return }
        let address = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !address.isEmpty, address.utf8.count <= 255,
              address.rangeOfCharacter(from: .controlCharacters) == nil,
              port != 0, let endpointPort = NWEndpoint.Port(rawValue: port) else {
            fail(s, "직접 연결할 주소와 포트를 확인하세요.")
            return
        }
        connect(s, NWConnection(
            host: NWEndpoint.Host(address),
            port: endpointPort,
            using: .tcp
        ))
    }

    func approve(_ peer: String) {
        guard let s = session, let c = s.connection,
              s.pinned.isEmpty, !s.issuing, !s.contact.isEmpty,
              current(s, c) else { return }
        guard peer == s.contact, candidate == peer, isHex(peer, length: 128) else {
            fail(s, "승인한 연락처와 현재 연결 상대가 다릅니다.")
            return
        }
        // The caller has committed the pair. Rust independently enforces it.
        candidate = ""
        issueProof(s, c)
    }

    func stop() {
        let old = session
        old?.permit.invalidate()
        session = nil
        old?.deadline?.cancel()
        old?.listener?.cancel()
        old?.browser?.cancel()
        old?.connection?.cancel()
        old?.queue.removeAll()
        old?.offered.removeAll()
        old?.endpoints.removeAll()
        candidate = ""
        names = []
        port = 0
        active = false
        running = false
        status = "연결 중지됨"
    }

    func offer(_ ids: [String]) {
        guard let s = session, let c = s.connection, s.authenticated else { return }
        do {
            try enqueue(ids, s, c)
        } catch {
            if current(s, c) { fail(s, error.localizedDescription) }
        }
    }

    private func inTime(_ s: Session) -> Bool {
        guard session === s else { return false }
        guard !s.phase.expired else {
            fail(s, s.phase.message)
            return false
        }
        return true
    }

    private func current(_ s: Session, _ c: NWConnection) -> Bool {
        s.connection === c && inTime(s)
    }

    private func check(_ s: Session, _ c: NWConnection, _ limit: Deadline? = nil) throws {
        guard current(s, c) else { throw CancellationError() }
        if let limit, limit.expired { throw Problem(limit.message) }
    }

    private func fail(_ s: Session, _ message: String) {
        guard session === s else { return }
        stop()
        status = message
    }

    private func timer(_ s: Session, _ limit: Deadline) -> Task<Void, Never> {
        let connection = s.connection
        return Task { @MainActor [weak self, weak s, weak connection] in
            do {
                try await ContinuousClock().sleep(until: limit.end, tolerance: .zero)
            } catch {
                return
            }
            guard !Task.isCancelled, let self, let s,
                  self.session === s, s.connection === connection else { return }
            self.fail(s, limit.message)
        }
    }

    private func arm(_ s: Session, _ seconds: Int, _ message: String) -> Bool {
        guard inTime(s) else { return false }
        let next = Deadline(seconds, message)
        s.deadline?.cancel()
        s.phase = next
        s.deadline = timer(s, next)
        return true
    }

    private func perform(
        _ s: Session,
        _ c: NWConnection,
        _ action: @escaping @MainActor () async throws -> Void
    ) {
        Task { @MainActor in
            guard self.current(s, c) else { return }
            do {
                try await action()
            } catch {
                guard self.current(s, c) else { return }
                self.fail(s, "연결 종료 · \(error.localizedDescription)")
            }
        }
    }

    private func connect(_ s: Session, _ c: NWConnection) {
        guard session === s, s.connection == nil, inTime(s) else {
            c.cancel()
            return
        }
        // A session never replaces its connection.
        s.connection = c
        s.listener?.cancel()
        s.listener = nil
        s.browser?.cancel()
        s.browser = nil
        s.endpoints.removeAll()
        names = []
        port = 0
        status = "연결 중 · \(Self.notice)"
        guard arm(s, 20, "연결 시간이 지났습니다.") else { return }

        c.stateUpdateHandler = { [weak self, weak s, weak c] state in
            Task { @MainActor in
                guard let self, let s, let c, self.current(s, c) else { return }
                switch state {
                case .ready:
                    guard !s.started else { return }
                    guard self.arm(s, 20, "연락처 교환 시간이 지났습니다.") else { return }
                    s.started = true
                    self.perform(s, c) {
                        try await self.exchangeHello(s, c)
                    }
                case .waiting where !s.authenticated:
                    // Keep the existing phase deadline and any pending approval.
                    if !s.started {
                        self.status = "상대 네트워크 대기 중 · \(Self.notice)"
                    }
                case .failed, .waiting, .cancelled:
                    self.fail(s, "상대와의 연결이 끊겼습니다.")
                default:
                    break
                }
            }
        }
        c.start(queue: .main)
    }

    private func exchangeHello(_ s: Session, _ c: NWConnection) async throws {
        try await write(["type": "hello", "contact": s.me, "nonce": s.nonce], s, c)
        try check(s, c)
        let hello = try await read("hello", ["contact", "nonce"], s, c)
        try check(s, c)
        guard let contact = hello["contact"], isHex(contact, length: 128),
              contact != s.me,
              let nonce = hello["nonce"], isHex(nonce, length: 64),
              nonce != s.nonce else {
            throw Problem("상대 연락처 또는 연결 난수가 올바르지 않습니다.")
        }
        guard s.pinned.isEmpty || s.pinned == contact else {
            throw Problem("이미 고정된 상대와 연락처가 다릅니다.")
        }

        s.contact = contact
        s.remoteNonce = nonce
        guard arm(s, 120, "양쪽 승인 또는 연결 증명 대기 시간이 지났습니다.") else { return }

        if s.pinned.isEmpty {
            status = "양쪽 확인번호를 대조하고 승인하세요. \(Self.notice)"
            candidate = contact
        } else {
            issueProof(s, c)
        }

        // Buffer at most one proof while local approval is pending.
        let frame = try await read("proof", ["proof"], s, c)
        try check(s, c)
        guard let proof = frame["proof"], isHex(proof, length: 128) else {
            throw Problem("상대 연결 증명 형식이 올바르지 않습니다.")
        }
        s.remoteProof = proof
        verifyIfPossible(s, c)
    }

    private func issueProof(_ s: Session, _ c: NWConnection) {
        guard current(s, c), !s.issuing, !s.contact.isEmpty else { return }
        s.issuing = true
        status = "양쪽 연결 증명 대기 중 · \(Self.notice)"

        perform(s, c) {
            let result = try await self.request(
                "proof", ["local": s.nonce, "remote": s.remoteNonce], s, c
            )
            try self.check(s, c)
            guard let proof = result["proof"] as? String, isHex(proof, length: 128) else {
                throw Problem("내 연결 증명을 만들 수 없습니다.")
            }
            try await self.write(["type": "proof", "proof": proof], s, c)
            try self.check(s, c)
            s.proofSent = true
            self.verifyIfPossible(s, c)
        }
    }

    private func verifyIfPossible(_ s: Session, _ c: NWConnection) {
        guard current(s, c), s.proofSent, let proof = s.remoteProof,
              !s.verifying else { return }
        s.verifying = true
        status = "상대 증명과 전송 준비 서명 확인 중"
        guard arm(s, 30, "연결 인증 시간이 지났습니다.") else { return }

        perform(s, c) {
            let fields = ["local": s.nonce, "remote": s.remoteNonce, "proof": proof]
            let verified = try await self.request("verify", fields, s, c)
            try self.check(s, c)
            guard verified["valid"] as? Bool == true else {
                throw Problem("상대 연결 증명을 확인할 수 없습니다.")
            }

            let signed = try await self.request("ready", fields, s, c)
            try self.check(s, c)
            guard let ready = signed["ready"] as? String, isHex(ready, length: 128) else {
                throw Problem("전송 준비 서명을 만들 수 없습니다.")
            }
            try await self.write(["type": "ready", "ready": ready], s, c)
            try self.check(s, c)

            let frame = try await self.read("ready", ["ready"], s, c)
            try self.check(s, c)
            guard let remoteReady = frame["ready"], isHex(remoteReady, length: 128) else {
                throw Problem("상대 전송 준비 서명 형식이 올바르지 않습니다.")
            }
            var verification = fields
            verification["ready"] = remoteReady
            let confirmed = try await self.request("verify-ready", verification, s, c)
            try self.check(s, c)
            guard confirmed["valid"] as? Bool == true else {
                throw Problem("상대 전송 준비 서명을 확인할 수 없습니다.")
            }

            guard self.arm(s, 900, "연결 시간이 끝났습니다. 다시 초대하거나 참여하세요.") else { return }
            s.authenticated = true
            self.candidate = ""
            self.active = true
            self.status = "연결됨 · 서명된 업무 동기화 중 · 최대 15분"

            let report = try await self.request("direct", [:], s, c)
            try self.check(s, c)
            try self.apply(report, s, c)
            try self.check(s, c)
            try await self.receivePackets(s, c)
        }
    }

    // Only locally selected operations and fields reach the engine.
    private func request(
        _ operation: String,
        _ fields: [String: String],
        _ s: Session,
        _ c: NWConnection
    ) async throws -> JSON {
        try check(s, c)
        var request: JSON = fields
        request["op"] = operation
        let result = try await s.engine.request(request, permit: s.permit)
        try check(s, c)

        guard result["me"] as? String == s.me,
              result["peer"] as? String == s.contact,
              let pair = result["pair"] as? String, !pair.isEmpty,
              s.pair.isEmpty || s.pair == pair else {
            throw Problem("고정된 상대 또는 연결 정보가 일치하지 않습니다.")
        }
        s.pair = pair
        return result
    }

    private func apply(_ report: JSON, _ s: Session, _ c: NWConnection) throws {
        try check(s, c)
        guard let ids = report["outbox"] as? [String] else {
            throw Problem("전송할 업무 목록을 확인할 수 없습니다.")
        }
        try enqueue(ids, s, c)
        onChange?()
    }

    private func enqueue(_ ids: [String], _ s: Session, _ c: NWConnection) throws {
        try check(s, c)
        guard s.authenticated else { throw Problem("아직 연결 인증이 끝나지 않았습니다.") }
        for id in ids {
            guard isHex(id, length: 64) else {
                throw Problem("업무 식별자 형식이 올바르지 않습니다.")
            }
            if s.offered.contains(id) { continue }
            guard s.offered.count < Self.maxPackets else {
                throw Problem("한 연결의 송신 업무 식별자 한도 775건을 넘었습니다.")
            }
            s.offered.insert(id)
            s.queue.append(id)
        }
        guard !s.sending, !s.queue.isEmpty else { return }
        s.sending = true

        perform(s, c) {
            while !s.queue.isEmpty {
                try self.check(s, c)
                try self.reservePacket(s, sending: true)
                let id = s.queue.removeFirst()
                // Rust seals only persisted, signed events authored locally.
                let result = try await self.request("wrap", ["id": id], s, c)
                try self.check(s, c)
                guard let packet = result["packet"] as? String,
                      Self.validPacket(packet) else {
                    throw Problem("암호화된 업무를 만들 수 없습니다.")
                }
                try await self.write(["type": "packet", "packet": packet], s, c)
                try self.check(s, c)
            }
            s.sending = false
        }
    }

    private func reservePacket(_ s: Session, sending: Bool) throws {
        guard s.authenticated else { throw Problem("아직 연결 인증이 끝나지 않았습니다.") }
        if sending {
            guard s.sentPackets < Self.maxPackets else {
                throw Problem("한 연결의 송신 한도 775건에 도달했습니다.")
            }
            s.sentPackets += 1
        } else {
            guard s.receivedPackets < Self.maxPackets else {
                throw Problem("한 연결의 수신 한도 775건에 도달했습니다.")
            }
            s.receivedPackets += 1
        }
    }

    private static func validPacket(_ packet: String) -> Bool {
        guard !packet.isEmpty, packet.utf8.count <= maxFrame,
              let data = Data(base64Encoded: packet) else { return false }
        return data.base64EncodedString() == packet
    }

    private func receivePackets(_ s: Session, _ c: NWConnection) async throws {
        while true {
            try check(s, c)
            let frame = try await read("packet", ["packet"], s, c)
            try check(s, c)
            guard let packet = frame["packet"], Self.validPacket(packet) else {
                throw Problem("받은 암호화 업무 형식이 올바르지 않습니다.")
            }
            try reservePacket(s, sending: false)
            let report = try await request("accept", ["packet": packet], s, c)
            try check(s, c)
            try apply(report, s, c)
        }
    }

    private func write(_ frame: Frame, _ s: Session, _ c: NWConnection) async throws {
        try check(s, c)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        let payload = try encoder.encode(frame)
        guard (1...Self.maxFrame).contains(payload.count) else {
            throw Problem("보낼 데이터가 허용 길이를 넘었습니다.")
        }

        var length = UInt32(payload.count).bigEndian
        var data = withUnsafeBytes(of: &length) { Data($0) }
        data.append(payload)

        let limit = Deadline(15, "데이터 전송 시간이 지났습니다.")
        let timeout = timer(s, limit)
        defer { timeout.cancel() }

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            c.send(content: data, completion: .contentProcessed { error in
                if error != nil {
                    continuation.resume(throwing: Problem("데이터를 보낼 수 없습니다."))
                } else {
                    continuation.resume(returning: ())
                }
            })
        }
        try check(s, c, limit)
    }

    private func read(
        _ type: String,
        _ fields: [String],
        _ s: Session,
        _ c: NWConnection
    ) async throws -> Frame {
        // Start the incomplete-frame timeout as soon as the first byte arrives.
        let first = try await receiveExactly(1, s, c)
        try check(s, c)
        let limit = Deadline(15, "데이터를 끝까지 받지 못했습니다.")
        let timeout = timer(s, limit)
        defer { timeout.cancel() }

        let rest = try await receiveExactly(3, s, c)
        try check(s, c, limit)
        let length = (first + rest).reduce(0) { ($0 << 8) | Int($1) }
        guard (1...Self.maxFrame).contains(length) else {
            throw Problem("받은 데이터 길이가 허용 범위를 벗어났습니다.")
        }

        let payload = try await receiveExactly(length, s, c)
        try check(s, c, limit)

        // No valid field name or value contains a colon. Counting separators
        // also rejects duplicate keys that a dictionary decoder could collapse.
        guard let frame = try? JSONDecoder().decode(Frame.self, from: payload),
              frame["type"] == type,
              frame.count == fields.count + 1,
              fields.allSatisfy({ frame[$0] != nil }),
              payload.lazy.filter({ $0 == 0x3A }).count == frame.count else {
            throw Problem("예상하지 않은 데이터 형식 또는 수신 순서입니다.")
        }
        try check(s, c, limit)
        return frame
    }

    private func receiveExactly(
        _ count: Int,
        _ s: Session,
        _ c: NWConnection
    ) async throws -> Data {
        try check(s, c)
        let data: Data = try await withCheckedThrowingContinuation { continuation in
            c.receive(minimumIncompleteLength: count, maximumLength: count) {
                data, _, _, error in
                guard error == nil, let data, data.count == count else {
                    continuation.resume(throwing: Problem("상대 연결이 끊겼거나 데이터가 불완전합니다."))
                    return
                }
                continuation.resume(returning: data)
            }
        }
        try check(s, c)
        return data
    }
}
