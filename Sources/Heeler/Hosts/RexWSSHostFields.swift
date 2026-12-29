import SwiftUI
import HeelerCore
import HeelerDomain

/// The one address a Rex Host reached over Tailscale WSS needs, with its
/// validation shown inline.
struct RexWSSAddressSection: View {
    @Binding var url: String

    private var isInvalid: Bool {
        let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        return !trimmed.isEmpty && RexWSSEndpoint(trimmed) == nil
    }

    var body: some View {
        Section {
            TextField(text: $url, prompt: Text(verbatim: "https://mymac.tailnet.ts.net")) {
                Text("URL")
            }
                .textContentType(.URL)
                .keyboardType(.URL)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
                .accessibilityIdentifier("hosts.rexwss.url")
            if isInvalid {
                Label("Enter an https:// or wss:// address.", systemImage: "exclamationmark.triangle")
                    .font(.footnote)
                    .foregroundStyle(.errorInk)
                    .accessibilityIdentifier("hosts.rexwss.urlError")
            }
        } header: {
            Text("Tailscale Address")
        } footer: {
            Text("The HTTPS address of the Rex server's Tailscale. Tailscale must be on this iPhone: the tailnet identifies it, so no user or key is needed.")
        }
    }
}

/// Add a Rex Host reached over Tailscale WSS. It has no key to trust and no
/// Servers to look for, so it is one form and the Host is saved on Add.
struct NewRexWSSHostView: View {
    let catalog: HostStore
    /// Called with the new Host once it is in the catalog.
    let onAdded: @MainActor (Host.ID) -> Void

    @State private var draft = HostDraft.rexWSS()
    @State private var saveFailure: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("Host") {
                    TextField("Name (optional)", text: $draft.name)
                    Picker("Icon", selection: $draft.icon) {
                        ForEach(HostIcon.allCases) { icon in
                            Label(icon.title, systemImage: icon.symbolName).tag(icon)
                        }
                    }
                }
                RexWSSAddressSection(url: $draft.rexWSSURL)
            }
            .navigationTitle("Rex over Tailscale")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") { add() }
                        .disabled(!draft.canSave(editing: nil))
                        .accessibilityIdentifier("hosts.rexwss.add")
                }
            }
            .alert(
                "Could Not Add the Host",
                isPresented: Binding(
                    get: { saveFailure != nil },
                    set: { if !$0 { saveFailure = nil } })
            ) {
                Button("OK", role: .cancel) { saveFailure = nil }
            } message: {
                Text(saveFailure ?? "")
            }
        }
        .interactiveDismissDisabled(draft != HostDraft.rexWSS())
    }

    private func add() {
        guard draft.canSave(editing: nil), let host = draft.makeHost() else { return }
        do {
            try catalog.add(host)
        } catch {
            saveFailure = String(localized: "The Host could not be saved.")
            return
        }
        onAdded(host.id)
    }
}
