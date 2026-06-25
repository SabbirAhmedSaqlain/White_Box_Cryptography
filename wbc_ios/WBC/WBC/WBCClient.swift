//
//  WBCClient.swift
//  WBC
//
//  Thin async HTTP client for the WBC provisioning server.
//

import Foundation

// MARK: - Wire models

struct ProvisionResponse: Decodable {
    let device_id: String
    let name: String
    let cipher: String
    let key_version: Int
    let fingerprint: String
    let tables: WBTables
}

struct ChallengeResponse: Decodable {
    let device_id: String
    let nonce: String
}

struct VerifyResponse: Decodable {
    let device_id: String
    let verified: Bool
    let detail: String
}

struct APIErrorBody: Decodable { let detail: String }

enum WBCClientError: LocalizedError {
    case http(Int, String)
    case transport(String)

    var errorDescription: String? {
        switch self {
        case let .http(code, msg): return "Server \(code): \(msg)"
        case let .transport(msg): return "Network: \(msg)"
        }
    }
}

/// Talks to the WBC server. Base URL defaults to the local dev server.
struct WBCClient {
    var baseURL: URL

    init(baseURL: URL = URL(string: "http://127.0.0.1:8000")!) {
        self.baseURL = baseURL
    }

    /// Register and return both the typed provision and the raw response bytes
    /// (the caller persists the raw `tables` object so nothing is lost in re-encoding).
    func register(name: String) async throws -> (ProvisionResponse, Data) {
        let data = try await postRaw("/api/v1/devices/register", body: ["name": name])
        return (try JSONDecoder().decode(ProvisionResponse.self, from: data), data)
    }

    func reprovision(deviceID: String) async throws -> (ProvisionResponse, Data) {
        let data = try await postRaw("/api/v1/devices/\(deviceID)/reprovision", body: nil)
        return (try JSONDecoder().decode(ProvisionResponse.self, from: data), data)
    }

    func challenge(deviceID: String) async throws -> ChallengeResponse {
        try await post("/api/v1/devices/\(deviceID)/challenge", body: nil)
    }

    func verify(deviceID: String, nonce: String, ciphertext: String) async throws -> VerifyResponse {
        try await post(
            "/api/v1/devices/\(deviceID)/verify",
            body: ["nonce": nonce, "ciphertext": ciphertext]
        )
    }

    // MARK: - Core

    private func post<T: Decodable>(_ path: String, body: [String: String]?) async throws -> T {
        let data = try await postRaw(path, body: body)
        return try JSONDecoder().decode(T.self, from: data)
    }

    private func postRaw(_ path: String, body: [String: String]?) async throws -> Data {
        var req = URLRequest(url: baseURL.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let body {
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        } else {
            req.httpBody = Data("{}".utf8) // FastAPI bodies-optional endpoints accept empty obj
        }

        let data: Data
        let resp: URLResponse
        do {
            (data, resp) = try await URLSession.shared.data(for: req)
        } catch {
            throw WBCClientError.transport(error.localizedDescription)
        }

        guard let http = resp as? HTTPURLResponse else {
            throw WBCClientError.transport("no HTTP response")
        }
        guard (200..<300).contains(http.statusCode) else {
            let detail = (try? JSONDecoder().decode(APIErrorBody.self, from: data))?.detail
                ?? String(data: data, encoding: .utf8) ?? "unknown error"
            throw WBCClientError.http(http.statusCode, detail)
        }
        return data
    }
}
