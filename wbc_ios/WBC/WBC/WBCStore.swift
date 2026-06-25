//
//  WBCStore.swift
//  WBC
//
//  Local persistence of the provisioned white-box instance. The table blob is
//  the device's "secret" — it stays on device after provisioning and is never
//  re-fetched. In production the file should be encrypted at rest with a key
//  held in the Secure Enclave; here we keep it in the app sandbox for clarity.
//

import Foundation

struct ProvisionedDevice: Codable {
    let deviceID: String
    let name: String
    let cipher: String
    let keyVersion: Int
    let fingerprint: String
}

enum WBCStore {
    private static let metaKey = "wbc.provisioned.device"

    private static var tablesURL: URL {
        let dir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return dir.appendingPathComponent("wbc_tables.json")
    }

    static func save(provision: ProvisionResponse, rawTablesJSON: Data) throws {
        let meta = ProvisionedDevice(
            deviceID: provision.device_id,
            name: provision.name,
            cipher: provision.cipher,
            keyVersion: provision.key_version,
            fingerprint: provision.fingerprint
        )
        UserDefaults.standard.set(try JSONEncoder().encode(meta), forKey: metaKey)
        try rawTablesJSON.write(to: tablesURL, options: [.atomic, .completeFileProtection])
    }

    static func loadMeta() -> ProvisionedDevice? {
        guard let data = UserDefaults.standard.data(forKey: metaKey) else { return nil }
        return try? JSONDecoder().decode(ProvisionedDevice.self, from: data)
    }

    static func loadEvaluator() throws -> WhiteBoxAES? {
        guard FileManager.default.fileExists(atPath: tablesURL.path) else { return nil }
        let data = try Data(contentsOf: tablesURL)
        return try WhiteBoxAES(json: data)
    }

    static func clear() {
        UserDefaults.standard.removeObject(forKey: metaKey)
        try? FileManager.default.removeItem(at: tablesURL)
    }
}
