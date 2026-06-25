//
//  WBCService.swift
//  WBC
//
//  Orchestrates the full white-box lifecycle on the device:
//    register/reprovision -> store tables locally -> compute white-box AES ->
//    attest to the server via challenge-response.
//

import Foundation

@MainActor
final class WBCService {
    private let client: WBCClient

    init(client: WBCClient = WBCClient()) {
        self.client = client
    }

    var provisioned: ProvisionedDevice? { WBCStore.loadMeta() }

    /// Register this device and persist its unique white-box table set.
    func provision(name: String) async throws -> ProvisionedDevice {
        let (resp, raw) = try await client.register(name: name)
        try persist(resp, raw: raw)
        return WBCStore.loadMeta()!
    }

    /// Ask the server for a fresh, re-diversified white-box (new seed / key version).
    func reprovision() async throws -> ProvisionedDevice {
        guard let meta = provisioned else { throw WBCRuntimeError.notProvisioned }
        let (resp, raw) = try await client.reprovision(deviceID: meta.deviceID)
        try persist(resp, raw: raw)
        return WBCStore.loadMeta()!
    }

    /// Encrypt an arbitrary 16-byte block locally using the stored white-box.
    func encrypt(hexBlock: String) throws -> String {
        guard let wb = try WBCStore.loadEvaluator() else { throw WBCRuntimeError.notProvisioned }
        return try wb.encryptHex(hexBlock)
    }

    /// Full attestation: fetch a challenge, compute white-box(nonce), submit it.
    func attest() async throws -> VerifyResponse {
        guard let meta = provisioned, let wb = try WBCStore.loadEvaluator() else {
            throw WBCRuntimeError.notProvisioned
        }
        let challenge = try await client.challenge(deviceID: meta.deviceID)
        let ciphertext = try wb.encryptHex(challenge.nonce)
        return try await client.verify(
            deviceID: meta.deviceID, nonce: challenge.nonce, ciphertext: ciphertext
        )
    }

    func reset() {
        WBCStore.clear()
    }

    // MARK: - Helpers

    private func persist(_ resp: ProvisionResponse, raw: Data) throws {
        // Extract just the `tables` object as raw JSON so the on-device blob is
        // exactly what the server emitted.
        guard
            let obj = try JSONSerialization.jsonObject(with: raw) as? [String: Any],
            let tables = obj["tables"]
        else { throw WBCRuntimeError.malformedResponse }
        let tablesData = try JSONSerialization.data(withJSONObject: tables)
        try WBCStore.save(provision: resp, rawTablesJSON: tablesData)
    }
}

enum WBCRuntimeError: LocalizedError {
    case notProvisioned
    case malformedResponse

    var errorDescription: String? {
        switch self {
        case .notProvisioned: return "Device is not provisioned yet."
        case .malformedResponse: return "Server response did not contain tables."
        }
    }
}
