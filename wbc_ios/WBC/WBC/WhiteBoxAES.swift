//
//  WhiteBoxAES.swift
//  WBC
//
//  Swift evaluator for the white-box AES-128 table set produced by the WBC
//  server (wbc/wbaes.py). It walks the lookup-table network to compute
//  AES(deviceKey, plaintext) WITHOUT the key ever appearing in memory — only
//  the tables exist on device, and the key is absorbed into them on the server.
//
//  This is a faithful port of `evaluate()` in wbaes.py; outputs match the
//  server's reference AES bit-for-bit (external encodings are the identity).
//

import Foundation

/// The white-box AES table set, decoded from the server's JSON.
///
/// Index conventions (mirror the Python generator):
///   II   : [round 0..8][col 0..3][pos 0..3][x 0..255] -> [8 nibbles]
///   XOR  : [round 0..8][col 0..3][nibble 0..7][step 0..2][idx 0..255] -> nibble
///   II10 : [byte 0..15][x 0..255] -> ciphertext byte
struct WBTables: Decodable {
    let version: Int
    let cipher: String
    let sr_in: [Int]
    let II: [[[[[UInt8]]]]]
    let XOR: [[[[[UInt8]]]]]
    let II10: [[UInt8]]
}

enum WhiteBoxError: Error {
    case badBlockSize
    case malformedTables
}

struct WhiteBoxAES {
    let tables: WBTables

    init(tables: WBTables) {
        self.tables = tables
    }

    init(json data: Data) throws {
        self.tables = try JSONDecoder().decode(WBTables.self, from: data)
    }

    /// Encrypt one 16-byte block using the white-box tables.
    func encryptBlock(_ pt: [UInt8]) throws -> [UInt8] {
        guard pt.count == 16 else { throw WhiteBoxError.badBlockSize }
        let sr = tables.sr_in
        let II = tables.II
        let XOR = tables.XOR
        let II10 = tables.II10

        var state = pt
        for r in 0..<9 {
            var newState = [UInt8](repeating: 0, count: 16)
            let rII = II[r]
            let rXOR = XOR[r]
            for c in 0..<4 {
                var outs = [[UInt8]](repeating: [], count: 4)
                for p in 0..<4 {
                    outs[p] = rII[c][p][Int(state[sr[4 * c + p]])]
                }
                let col = rXOR[c]
                for n in 0..<8 {
                    var v = outs[0][n]
                    v = col[n][0][Int((v << 4) | outs[1][n])]
                    v = col[n][1][Int((v << 4) | outs[2][n])]
                    v = col[n][2][Int((v << 4) | outs[3][n])]
                    let bytePos = 4 * c + n / 2
                    if n % 2 == 0 {
                        newState[bytePos] = (newState[bytePos] & 0x0F) | (v << 4)
                    } else {
                        newState[bytePos] = (newState[bytePos] & 0xF0) | v
                    }
                }
            }
            state = newState
        }

        var out = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 {
            out[i] = II10[i][Int(state[sr[i]])]
        }
        return out
    }

    /// Convenience: encrypt a 16-byte block given as hex, return hex.
    func encryptHex(_ hex: String) throws -> String {
        guard let block = Data(hex: hex), block.count == 16 else {
            throw WhiteBoxError.badBlockSize
        }
        let ct = try encryptBlock([UInt8](block))
        return Data(ct).hexString
    }
}

// MARK: - Hex helpers

extension Data {
    init?(hex: String) {
        let chars = Array(hex)
        guard chars.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(chars.count / 2)
        var i = 0
        while i < chars.count {
            guard let b = UInt8(String(chars[i...i + 1]), radix: 16) else { return nil }
            bytes.append(b)
            i += 2
        }
        self.init(bytes)
    }

    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }
}
