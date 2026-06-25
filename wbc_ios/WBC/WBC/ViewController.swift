//
//  ViewController.swift
//  WBC
//
//  Demo UI for the white-box cryptography flow:
//    1. Provision  — register with the server, receive & store a unique white-box.
//    2. Encrypt    — run AES locally through the table network (no key in memory).
//    3. Attest     — prove possession via server challenge-response.
//    4. Re-provision / Reset — rotate the on-device white-box, or wipe it.
//

import UIKit

class ViewController: UIViewController {

    private let service = WBCService()

    private let serverField = UITextField()
    private let statusLabel = UILabel()
    private let logView = UITextView()
    private var actionButtons: [UIButton] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "White-Box Crypto"
        view.backgroundColor = .systemBackground
        buildUI()
        refreshStatus()
        log("Ready. Start the WBC server, then tap Provision.")
    }

    // MARK: - UI

    private func buildUI() {
        let scroll = UIScrollView()
        scroll.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(scroll)

        let stack = UIStackView()
        stack.axis = .vertical
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        scroll.addSubview(stack)

        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            scroll.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scroll.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            stack.topAnchor.constraint(equalTo: scroll.contentLayoutGuide.topAnchor, constant: 16),
            stack.leadingAnchor.constraint(equalTo: scroll.frameLayoutGuide.leadingAnchor, constant: 16),
            stack.trailingAnchor.constraint(equalTo: scroll.frameLayoutGuide.trailingAnchor, constant: -16),
            stack.bottomAnchor.constraint(equalTo: scroll.contentLayoutGuide.bottomAnchor, constant: -16),
        ])

        let header = UILabel()
        header.text = "WBC Device Demo"
        header.font = .preferredFont(forTextStyle: .largeTitle)
        header.adjustsFontForContentSizeCategory = true
        stack.addArrangedSubview(header)

        serverField.text = "http://127.0.0.1:8000"
        serverField.placeholder = "Server URL"
        serverField.borderStyle = .roundedRect
        serverField.autocapitalizationType = .none
        serverField.autocorrectionType = .no
        serverField.keyboardType = .URL
        stack.addArrangedSubview(labeled("Server", serverField))

        statusLabel.numberOfLines = 0
        statusLabel.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
        statusLabel.textColor = .secondaryLabel
        stack.addArrangedSubview(card(statusLabel))

        stack.addArrangedSubview(button("1 · Provision (register & store white-box)", #selector(onProvision)))
        stack.addArrangedSubview(button("2 · Encrypt sample block locally", #selector(onEncrypt)))
        stack.addArrangedSubview(button("3 · Attest (challenge–response)", #selector(onAttest)))
        stack.addArrangedSubview(button("Re-provision (rotate white-box)", #selector(onReprovision)))
        stack.addArrangedSubview(button("Reset device", #selector(onReset), tint: .systemRed))

        let logTitle = UILabel()
        logTitle.text = "Log"
        logTitle.font = .preferredFont(forTextStyle: .headline)
        stack.addArrangedSubview(logTitle)

        logView.isEditable = false
        logView.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        logView.backgroundColor = .secondarySystemBackground
        logView.layer.cornerRadius = 8
        logView.heightAnchor.constraint(equalToConstant: 240).isActive = true
        stack.addArrangedSubview(logView)
    }

    private func labeled(_ text: String, _ field: UIView) -> UIView {
        let label = UILabel()
        label.text = text
        label.font = .preferredFont(forTextStyle: .subheadline)
        let v = UIStackView(arrangedSubviews: [label, field])
        v.axis = .vertical
        v.spacing = 4
        return v
    }

    private func card(_ inner: UIView) -> UIView {
        let container = UIView()
        container.backgroundColor = .secondarySystemBackground
        container.layer.cornerRadius = 8
        inner.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(inner)
        NSLayoutConstraint.activate([
            inner.topAnchor.constraint(equalTo: container.topAnchor, constant: 12),
            inner.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -12),
            inner.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 12),
            inner.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -12),
        ])
        return container
    }

    private func button(_ title: String, _ action: Selector, tint: UIColor = .systemBlue) -> UIButton {
        var config = UIButton.Configuration.filled()
        config.title = title
        config.baseBackgroundColor = tint
        config.cornerStyle = .medium
        config.titleAlignment = .center
        let b = UIButton(configuration: config)
        b.addTarget(self, action: action, for: .touchUpInside)
        b.heightAnchor.constraint(greaterThanOrEqualToConstant: 48).isActive = true
        actionButtons.append(b)
        return b
    }

    // MARK: - Actions

    @objc private func onProvision() {
        run("Provisioning…") {
            let dev = try await self.makeService().provision(name: UIDevice.current.name)
            self.log("✅ Provisioned \(dev.deviceID)")
            self.log("   key v\(dev.keyVersion) · fingerprint \(dev.fingerprint)")
        }
    }

    @objc private func onReprovision() {
        run("Re-provisioning…") {
            let dev = try await self.makeService().reprovision()
            self.log("🔄 New white-box fingerprint \(dev.fingerprint) (key v\(dev.keyVersion))")
        }
    }

    @objc private func onEncrypt() {
        let sample = "00112233445566778899aabbccddeeff"
        run("Encrypting…") {
            let ct = try self.makeService().encrypt(hexBlock: sample)
            self.log("🔐 whitebox_AES(\(sample))")
            self.log("        = \(ct)")
            self.log("   (key never materialized in memory)")
        }
    }

    @objc private func onAttest() {
        run("Attesting…") {
            let result = try await self.makeService().attest()
            if result.verified {
                self.log("🛡️ Attestation PASSED — \(result.detail)")
            } else {
                self.log("⚠️ Attestation FAILED — \(result.detail)")
            }
        }
    }

    @objc private func onReset() {
        service.reset()
        log("🗑️ Device reset. Re-provision to continue.")
        refreshStatus()
    }

    // MARK: - Plumbing

    /// Build a service bound to whatever URL is in the field.
    private func makeService() -> WBCService {
        if let text = serverField.text, let url = URL(string: text) {
            return WBCService(client: WBCClient(baseURL: url))
        }
        return service
    }

    private func run(_ status: String, _ work: @escaping () async throws -> Void) {
        setBusy(true)
        log("→ \(status)")
        Task {
            defer { self.setBusy(false); self.refreshStatus() }
            do {
                try await work()
            } catch {
                self.log("❌ \(error.localizedDescription)")
            }
        }
    }

    private func setBusy(_ busy: Bool) {
        actionButtons.forEach { $0.isEnabled = !busy }
    }

    private func refreshStatus() {
        if let dev = service.provisioned {
            statusLabel.text = """
            Status: PROVISIONED
            device_id: \(dev.deviceID)
            cipher: \(dev.cipher)
            key version: \(dev.keyVersion)
            fingerprint: \(dev.fingerprint)
            """
        } else {
            statusLabel.text = "Status: NOT PROVISIONED"
        }
    }

    private func log(_ line: String) {
        logView.text += (logView.text.isEmpty ? "" : "\n") + line
        let end = NSRange(location: logView.text.count, length: 0)
        logView.scrollRangeToVisible(end)
    }
}
