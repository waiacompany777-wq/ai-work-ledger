import AppKit
import Foundation

@MainActor
func chooseFileSizes() throws -> String? {
    let panel = NSOpenPanel()
    panel.title = "파일 크기 확인"
    panel.message = "일반 파일 1~32개를 선택하세요. 각 파일을 확인한 시점의 크기(바이트)만 초안에 넣습니다. 이름과 내용은 포함하지 않습니다."
    panel.prompt = "초안에 넣기"
    panel.canChooseFiles = true
    panel.canChooseDirectories = false
    panel.canCreateDirectories = false
    panel.allowsMultipleSelection = true
    panel.resolvesAliases = false
    panel.treatsFilePackagesAsDirectories = false

    switch panel.runModal() {
    case .OK:
        return try fileSnapshot(panel.urls)
    case .cancel:
        return nil
    default:
        throw Problem("파일 선택을 완료하지 못했습니다.")
    }
}

// 파일마다 확인한 시점의 논리적 바이트 크기만 기록한다.
// 파일 내용은 열지 않으며 경로나 이름을 초안에 넣지 않는다.
func fileSnapshot(_ urls: [URL]) throws -> String {
    guard (1...32).contains(urls.count) else {
        throw Problem("파일은 1~32개를 선택하세요.")
    }

    var paths = Set<String>()
    var sizes: [Int64] = []

    for (index, originalURL) in urls.enumerated() {
        let number = index + 1
        guard originalURL.isFileURL,
              originalURL.host?.isEmpty != false ||
                originalURL.host?.lowercased() == "localhost" else {
            throw Problem("\(number)번은 로컬 파일이 아닙니다.")
        }

        let path = originalURL.standardizedFileURL.path
        guard paths.insert(path).inserted else {
            throw Problem("\(number)번 파일이 중복됐습니다.")
        }

        var url = originalURL
        url.removeAllCachedResourceValues()

        let volume: URLResourceValues
        do {
            volume = try url.resourceValues(forKeys: [.volumeIsLocalKey])
        } catch {
            throw Problem("\(number)번 파일의 저장 위치를 확인할 수 없습니다.")
        }

        guard volume.volumeIsLocal == true else {
            throw Problem("\(number)번은 로컬 저장소의 파일이어야 합니다.")
        }

        let values: URLResourceValues
        do {
            values = try url.resourceValues(forKeys: [
                .isRegularFileKey,
                .isDirectoryKey,
                .isSymbolicLinkKey,
                .isAliasFileKey,
                .isPackageKey,
                .isUbiquitousItemKey,
                .fileSizeKey
            ])
        } catch {
            throw Problem("\(number)번 파일 정보를 확인할 수 없습니다.")
        }

        guard values.isUbiquitousItem != true else {
            throw Problem("\(number)번은 iCloud 파일입니다.")
        }

        guard values.isRegularFile == true,
              values.isDirectory == false,
              values.isSymbolicLink == false,
              values.isAliasFile != true,
              values.isPackage != true else {
            throw Problem("\(number)번은 일반 파일이어야 합니다.")
        }

        guard let size = values.fileSize, size >= 0 else {
            throw Problem("\(number)번 파일 크기를 확인할 수 없습니다.")
        }

        guard size <= 1_000_000_000 else {
            throw Problem("\(number)번 파일이 10억 바이트를 넘습니다.")
        }

        sizes.append(Int64(size))
    }

    return try measurementSnapshot(item: "files", unit: "byte", values: sizes)
}

func movementSnapshot(_ text: String, unit: String) throws -> String {
    guard unit == "개" || unit == "g" else {
        throw Problem("단위는 개 또는 g만 가능합니다.")
    }

    guard text.utf8.count <= 1024 else {
        throw Problem("입력이 1024바이트를 넘습니다.")
    }

    var normalized = text.replacingOccurrences(of: "\r\n", with: "\n")
    if normalized.hasSuffix("\n") {
        normalized.removeLast()
    }

    guard !normalized.isEmpty else {
        throw Problem("숫자를 한 줄에 하나씩 입력하세요.")
    }

    let lines = normalized.split(separator: "\n", omittingEmptySubsequences: false)
    guard (1...32).contains(lines.count) else {
        throw Problem("숫자는 1~32줄이어야 합니다.")
    }

    var movements: [Int64] = []
    for (index, line) in lines.enumerated() {
        let number = index + 1

        guard !line.isEmpty else {
            throw Problem("\(number)번째 줄이 비어 있습니다.")
        }

        guard let value = Int64(line),
              String(value).utf8.elementsEqual(line.utf8) else {
            throw Problem("\(number)번째 줄의 정수 형식을 확인하세요.")
        }

        guard (-1_000_000_000...1_000_000_000).contains(value) else {
            throw Problem("\(number)번째 줄의 절댓값이 10억을 넘습니다.")
        }

        movements.append(value)
    }

    return try measurementSnapshot(item: "item", unit: unit, values: movements)
}

private func measurementSnapshot(
    item: String,
    unit: String,
    values: [Int64]
) throws -> String {
    let entries = values.enumerated().map { index, value in
        "\(index + 1):\(value)"
    }
    let snapshot = "\(item) \(unit) \(values.count) " + entries.joined(separator: " ")

    guard snapshot.utf8.count <= 1024 else {
        throw Problem("초안이 1024바이트를 넘습니다.")
    }

    return snapshot
}