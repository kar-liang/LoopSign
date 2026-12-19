import Foundation
import Compression
import CoreGraphics
import UIKit

/// 从 Assets.car 中提取 App 图标，作为散装 PNG 缺失时的兜底。
///
/// 结构（按真实 Assets.car 核对，XMGO / MangaDock / MeloX / GTA6 助手）：
/// BOMStore（大端块表）→ FACETKEYS 找图标 facet 的 identifier（facet key 末位）
/// → RENDITIONS 里 identifier 属性（类型 17）匹配的 rendition
/// → CSI 头（'ISTC'，宽高与像素格式）→ deepmap2（'MLEC' 头 + 'KCBC' 分块，
/// 每块 LZFSE 压缩的 BGRA 行数据）。像素为预乘 BGRA，拼回 CGImage 后转 PNG。
enum AssetsCarIconExtractor {
    static func iconData(carData: Data, preferredIconName: String?) -> Data? {
        guard carData.count > 64, carData.count <= 128_000_000 else { return nil }
        let bytes = [UInt8](carData)
        guard let bom = BOMStore(bytes: bytes) else { return nil }
        guard let keyFormat = bom.block(named: "KEYFORMAT"),
              let attributes = keyAttributes(keyFormat),
              let identifierPosition = attributes.firstIndex(of: 17) else { return nil }
        let elementPosition = attributes.firstIndex(of: 7)

        guard let identifier = iconIdentifier(bom: bom, preferredIconName: preferredIconName) else { return nil }
        let renditions = bom.renditions()
        let matched = renditions.filter { rendition in
            rendition.key.count > identifierPosition && rendition.key[identifierPosition] == identifier
        }
        guard !matched.isEmpty else { return nil }

        // BGRA deepmap2 优先：默认外观（element 最小）→ 像素数最大。
        let bgra = matched.filter { $0.pixelFormat == "BGRA" && $0.width > 0 && $0.height > 0 }
        let ordered = bgra.sorted { lhs, rhs in
            let lhsElement = elementPosition.flatMap { lhs.key.indices.contains($0) ? lhs.key[$0] : nil } ?? 0
            let rhsElement = elementPosition.flatMap { rhs.key.indices.contains($0) ? rhs.key[$0] : nil } ?? 0
            if lhsElement != rhsElement { return lhsElement < rhsElement }
            return lhs.width * lhs.height > rhs.width * rhs.height
        }
        for rendition in ordered {
            if let pixels = decodeDeepmap(rendition.data, width: rendition.width, height: rendition.height),
               let png = pngData(bgraPixels: pixels, width: rendition.width, height: rendition.height) {
                return png
            }
        }
        // JPEG / PNG 形式的 rendition 兜底
        for rendition in matched {
            if let png = embeddedImagePNG(rendition.data) { return png }
        }
        return nil
    }

    // MARK: - Facet

    private static func iconIdentifier(bom: BOMStore, preferredIconName: String?) -> UInt16? {
        let facets = bom.facetIdentifiers()
        if let preferredIconName, let identifier = facets[preferredIconName] { return identifier }
        if let identifier = facets["AppIcon"] { return identifier }
        // 备用图标名（如 AppIcon-Alternate）取字典序第一个，保证确定性
        return facets.keys.filter { $0.hasPrefix("AppIcon") }.sorted().first.flatMap { facets[$0] }
    }

    /// KEYFORMAT：'tmfk' + 保留字 + 属性个数，随后是小端属性类型数组。
    private static func keyAttributes(_ data: [UInt8]) -> [UInt32]? {
        guard data.count >= 12 else { return nil }
        let count = Int(le32(data, 8))
        guard count > 0, count <= 64, data.count >= 12 + count * 4 else { return nil }
        return (0..<count).map { le32(data, 12 + $0 * 4) }
    }

    // MARK: - Deepmap2

    /// 解 deepmap2：'MLEC' 头后是 'KCBC' 分块链，每块含行数与 LZFSE 压缩长度。
    /// 逐个尝试 'MLEC' 候选位置，以分块链完整走完且行数合计等于高度为准。
    private static func decodeDeepmap(_ data: [UInt8], width: Int, height: Int) -> [UInt8]? {
        guard width > 0, height > 0, width <= 4096, height <= 4096,
              width * height * 4 <= 64_000_000 else { return nil }
        var searchStart = 44
        while let mlec = find([0x4D, 0x4C, 0x45, 0x43], in: data, from: searchStart) {
            if let pixels = decodeDeepmapChunks(data, from: mlec + 16, width: width, height: height) {
                return pixels
            }
            searchStart = mlec + 4
        }
        return nil
    }

    private static func decodeDeepmapChunks(_ data: [UInt8], from start: Int, width: Int, height: Int) -> [UInt8]? {
        var pixels: [UInt8] = []
        pixels.reserveCapacity(width * height * 4)
        var offset = start
        var totalRows = 0
        while offset + 20 <= data.count {
            guard Array(data[offset..<(offset + 4)]) == [0x4B, 0x43, 0x42, 0x43] else { return nil } // 'KCBC'
            let rows = Int(le32(data, offset + 12))
            let compressedSize = Int(le32(data, offset + 16))
            guard rows > 0, rows <= height, compressedSize > 0,
                  offset + 20 + compressedSize <= data.count else { return nil }
            let expected = rows * width * 4
            var decoded = [UInt8](repeating: 0, count: expected)
            let written = decoded.withUnsafeMutableBytes { destination in
                data.withUnsafeBytes { source in
                    compression_decode_buffer(destination.bindMemory(to: UInt8.self).baseAddress!,
                                              expected,
                                              source.bindMemory(to: UInt8.self).baseAddress! + offset + 20,
                                              compressedSize,
                                              nil,
                                              COMPRESSION_LZFSE)
                }
            }
            guard written == expected else { return nil }
            pixels.append(contentsOf: decoded)
            totalRows += rows
            offset += 20 + compressedSize
            if totalRows == height {
                // 分块链应正好走完整段数据（容忍尾部少量填充）
                return data.count - offset <= 64 ? pixels : nil
            }
            guard totalRows < height else { return nil }
        }
        return nil
    }

    // MARK: - 图片拼装

    private static func pngData(bgraPixels: [UInt8], width: Int, height: Int) -> Data? {
        guard bgraPixels.count == width * height * 4,
              let provider = CGDataProvider(data: Data(bgraPixels) as CFData),
              let image = CGImage(width: width,
                                  height: height,
                                  bitsPerComponent: 8,
                                  bitsPerPixel: 32,
                                  bytesPerRow: width * 4,
                                  space: CGColorSpaceCreateDeviceRGB(),
                                  bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue),
                                  provider: provider,
                                  decode: nil,
                                  shouldInterpolate: true,
                                  intent: .defaultIntent) else { return nil }
        let uiImage = UIImage(cgImage: image)
        // 图标展示最大 56pt，缩到 256 足够清晰且文件小
        let maxSide = 256
        guard width > maxSide || height > maxSide else { return uiImage.pngData() }
        let scale = CGFloat(maxSide) / CGFloat(max(width, height))
        let size = CGSize(width: CGFloat(width) * scale, height: CGFloat(height) * scale)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        let renderer = UIGraphicsImageRenderer(size: size, format: format)
        return renderer.image { _ in uiImage.draw(in: CGRect(origin: .zero, size: size)) }.pngData()
    }

    private static func embeddedImagePNG(_ data: [UInt8]) -> Data? {
        // JPEG：SOI .. EOI
        if let soi = find([0xFF, 0xD8, 0xFF], in: data, from: 44) {
            var eoi: Int?
            var cursor = soi
            while let found = find([0xFF, 0xD9], in: data, from: cursor) {
                eoi = found
                cursor = found + 2
            }
            if let eoi, let image = UIImage(data: Data(data[soi..<(eoi + 2)])) {
                return image.pngData()
            }
        }
        // PNG
        if let pngStart = find([0x89, 0x50, 0x4E, 0x47], in: data, from: 44),
           let image = UIImage(data: Data(data[pngStart...])) {
            return image.pngData()
        }
        return nil
    }

    // MARK: - 字节工具

    fileprivate static func le32(_ data: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(data[offset]) | (UInt32(data[offset + 1]) << 8) | (UInt32(data[offset + 2]) << 16) | (UInt32(data[offset + 3]) << 24)
    }

    private static func find(_ needle: [UInt8], in data: [UInt8], from start: Int) -> Int? {
        guard !needle.isEmpty, start >= 0, data.count >= needle.count else { return nil }
        var index = start
        while index + needle.count <= data.count {
            if data[index] == needle[0], Array(data[index..<(index + needle.count)]) == needle {
                return index
            }
            index += 1
        }
        return nil
    }
}

/// BOMStore 只读解析：大端块表 + 变量表 + B 树路径（与真实 Assets.car 核对）。
private struct BOMStore {
    struct Rendition {
        var key: [UInt16]
        var data: [UInt8]
        var width: Int
        var height: Int
        var pixelFormat: String
    }

    private let bytes: [UInt8]
    private let blocks: [(offset: Int, length: Int)]
    private let vars: [String: Int]

    init?(bytes: [UInt8]) {
        guard bytes.count >= 32, Array(bytes[0..<8]) == [0x42, 0x4F, 0x4D, 0x53, 0x74, 0x6F, 0x72, 0x65] else { return nil } // 'BOMStore'
        let blockCount = Int(Self.be32(bytes, 12))
        let indexOffset = Int(Self.be32(bytes, 16))
        let varsOffset = Int(Self.be32(bytes, 24))
        guard blockCount > 0, blockCount <= 100_000,
              indexOffset + 4 + blockCount * 8 <= bytes.count,
              varsOffset + 4 <= bytes.count else { return nil }
        // 块表首个 u32 不是块条目，条目从其后开始（与真实文件核对）
        self.blocks = (0..<blockCount).map { index in
            (offset: Int(Self.be32(bytes, indexOffset + 4 + index * 8)),
             length: Int(Self.be32(bytes, indexOffset + 4 + index * 8 + 4)))
        }
        var parsedVars: [String: Int] = [:]
        let varCount = Int(Self.be32(bytes, varsOffset))
        var cursor = varsOffset + 4
        for _ in 0..<varCount {
            guard cursor + 5 <= bytes.count else { return nil }
            let blockIndex = Int(Self.be32(bytes, cursor))
            let nameLength = Int(bytes[cursor + 4])
            guard cursor + 5 + nameLength <= bytes.count else { return nil }
            let name = String(decoding: bytes[(cursor + 5)..<(cursor + 5 + nameLength)], as: UTF8.self)
            parsedVars[name] = blockIndex
            cursor += 5 + nameLength
        }
        self.bytes = bytes
        self.vars = parsedVars
    }

    func block(named name: String) -> [UInt8]? {
        vars[name].flatMap { block($0) }
    }

    func block(_ index: Int) -> [UInt8]? {
        guard blocks.indices.contains(index) else { return nil }
        let (offset, length) = blocks[index]
        guard offset >= 0, length >= 0, offset + length <= bytes.count else { return nil }
        return Array(bytes[offset..<(offset + length)])
    }

    /// facet 名 → identifier（facet key 的末位 u16，与真实文件核对）。
    func facetIdentifiers() -> [String: UInt16] {
        var result: [String: UInt16] = [:]
        for (keyBlock, nameBlock) in treePaths(named: "FACETKEYS") {
            guard let keyData = block(keyBlock), let nameData = block(nameBlock) else { continue }
            let key = u16Key(keyData)
            guard let identifier = key.last else { continue }
            result[String(decoding: nameData, as: UTF8.self)] = identifier
        }
        return result
    }

    func renditions() -> [Rendition] {
        treePaths(named: "RENDITIONS").compactMap { (dataBlock, keyBlock) in
            guard let data = block(dataBlock), let keyData = block(keyBlock), data.count >= 28,
                  Array(data[0..<4]) == [0x49, 0x53, 0x54, 0x43] else { return nil } // 'ISTC'
            return Rendition(key: u16Key(keyData),
                             data: data,
                             width: Int(AssetsCarIconExtractor.le32(data, 12)),
                             height: Int(AssetsCarIconExtractor.le32(data, 16)),
                             pixelFormat: String(decoding: data[24..<28], as: UTF8.self))
        }
    }

    /// B 树路径：返回 (index0, index1) 对。RENDITIONS 中 index0 是数据块、index1 是 key 块；
    /// FACETKEYS 中 index0 是 key 块、index1 是名字块（均与真实文件核对）。
    private func treePaths(named name: String) -> [(Int, Int)] {
        guard let tree = block(named: name), tree.count >= 20,
              Array(tree[0..<4]) == [0x74, 0x72, 0x65, 0x65] else { return [] } // 'tree'
        let child = Int(Self.be32(tree, 8))
        var paths: [(Int, Int)] = []
        var visited = Set<Int>()
        collectPaths(node: child, into: &paths, visited: &visited, depth: 0)
        return paths
    }

    private func collectPaths(node: Int, into paths: inout [(Int, Int)], visited: inout Set<Int>, depth: Int) {
        guard depth <= 16, !visited.contains(node), let data = block(node), data.count >= 4 else { return }
        visited.insert(node)
        let isLeaf = Self.be16(data, 0) != 0
        let count = Int(Self.be16(data, 2))
        // 叶节点多两个 u32（前后指针），路径对从 12 开始；枝节点从 4 开始
        let headerSize = isLeaf ? 12 : 4
        guard data.count >= headerSize + count * 8 else { return }
        for index in 0..<count {
            let first = Int(Self.be32(data, headerSize + index * 8))
            let second = Int(Self.be32(data, headerSize + index * 8 + 4))
            if isLeaf {
                paths.append((first, second))
            } else {
                collectPaths(node: second, into: &paths, visited: &visited, depth: depth + 1)
            }
        }
    }

    private func u16Key(_ data: [UInt8]) -> [UInt16] {
        stride(from: 0, to: data.count - 1, by: 2).map {
            UInt16(data[$0]) | (UInt16(data[$0 + 1]) << 8)
        }
    }

    private static func be16(_ data: [UInt8], _ offset: Int) -> UInt16 {
        (UInt16(data[offset]) << 8) | UInt16(data[offset + 1])
    }

    private static func be32(_ data: [UInt8], _ offset: Int) -> UInt32 {
        (UInt32(data[offset]) << 24) | (UInt32(data[offset + 1]) << 16) | (UInt32(data[offset + 2]) << 8) | UInt32(data[offset + 3])
    }
}
