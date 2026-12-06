import SwiftUI
import AppKit
import UniformTypeIdentifiers
import Foundation

private struct ExportFormat: Identifiable, Hashable {
    let id: String
    let title: String
    let ext: String
    let detail: String
    static let all = [
        Self(id: "KeePassXC CSV", title: "KeePassXC Compatible CSV", ext: "csv", detail: "Standard KeePassXC-style columns, including nested group paths. Choose the KeePassXC importer in your destination app. Empty groups and custom metadata require another format."),
        Self(id: "CSV only", title: "Universal CSV (Extended)", ext: "csv", detail: "Active entries, custom fields, OTP and occupied group paths. Requires manual field mapping in many importers. For empty groups, use Complete archive."),
        Self(id: "Apple Passwords", title: "Apple Passwords", ext: "csv", detail: "Login details and supported TOTP secrets. KeePass groups are not imported by this CSV."),
        Self(id: "Bitwarden JSON", title: "Bitwarden JSON (with folders)", ext: "json", detail: "Active items and all active folders, including empty and nested folders."),
        Self(id: "Bitwarden", title: "Bitwarden CSV", ext: "csv", detail: "Logins and occupied folder paths only."),
        Self(id: "Groups CSV", title: "Groups CSV", ext: "csv", detail: "All group names, UUIDs and hierarchy, including empty and recycled groups. No password entries."),
        Self(id: "1Password", title: "1Password", ext: "csv", detail: "Login CSV for manual column mapping; KeePass groups are not included."),
        Self(id: "Complete ZIP", title: "Complete archive", ext: "zip", detail: "Entries, all groups (including empty), history, attachments and metadata."),
        Self(id: "JSON", title: "JSON", ext: "json", detail: "Structured data, all groups and binary content."),
        Self(id: "XML", title: "KeePass XML", ext: "xml", detail: "Decoded payload; KDBX4 attachments may be separate.")
    ]
}
private struct ExportRequest: Codable, Sendable {
    let source: String
    let keyfile: String?
    let password: String?
    let output: String
    let mode: String
}
private struct ExportResult: Codable, Sendable {
    let ok: Bool
    let active: Int?
    let total: Int?
    let groups: Int?
    let message: String?
}
private enum Engine {
    static func run(_ request: ExportRequest) throws -> ExportResult {
        var data = try JSONEncoder().encode(request)
        defer { data.resetBytes(in: 0..<data.count) }
        let response = data.withUnsafeBytes { bytes in
            kdbx_export_json(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
        guard let response else { throw CocoaError(.fileReadUnknown) }
        defer { kdbx_free_response(response) }
        return try JSONDecoder().decode(ExportResult.self, from: Data(String(cString: response).utf8))
    }
}

private struct CompletedExport {
    let destination: URL
    let format: ExportFormat
    let active: Int?
    let total: Int?
    let groups: Int?

    var summary: String {
        guard let active else { return "The export file was saved successfully." }
        if format.id == "Groups CSV", let groups { return "\(groups) groups exported (no password entries)." }
        if let groups {
            if format.id != "Bitwarden JSON", let total, total > active { return "\(active) active entries · \(total) entry versions · \(groups) groups" }
            return "\(active) active entries · \(groups) groups exported."
        }
        if format.ext != "csv", let total, total > active {
            return "\(active) active entries · \(total) total entry versions"
        }
        return "\(active) \(active == 1 ? "active entry" : "active entries") exported."
    }
}

private enum ExportPage {
    case configure
    case exporting
    case success(CompletedExport)
    case failure(String)
}

private struct ExportView: View {
    @State private var database: URL?
    @State private var keyfile: URL?
    @State private var password = ""
    @State private var reveal = false
    @State private var keyOnly = false
    @State private var advanced = false
    @State private var format = ExportFormat.all[0]
    @State private var page: ExportPage = .configure
    @State private var dragging = false
    @State private var showWarning = false
    @FocusState private var passwordFocused: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var configuring: Bool {
        if case .configure = page { return true }
        return false
    }
    private var ready: Bool { configuring && database != nil && (!keyOnly || keyfile != nil) }

    private func navigate(_ next: ExportPage) {
        withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.18)) { page = next }
    }

    var body: some View {
        VStack(spacing: 0) {
            switch page {
            case .configure:
                if let database { editor(database) } else { emptyState }
                Divider()
                HStack(spacing: 9) {
                    Label("On-device processing", systemImage: "lock.shield")
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 8)
                    Button("Export…") { showWarning = true }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!ready)
                }
                .font(.callout)
                .padding(.horizontal, 22).padding(.vertical, 13)
            case .exporting:
                progressPage
            case .success(let completed):
                successPage(completed)
            case .failure(let message):
                failurePage(message)
            }
        }
        .frame(width: 550, height: 400)
        .background(.background)
        .alert("Export unencrypted data?", isPresented: $showWarning) {
            Button("Continue") { saveAndExport() }
            Button("Cancel", role: .cancel) { }
        } message: {
            Text("The export contains readable passwords and OTP secrets. Complete archives and JSON can also contain historical and deleted entries. Save privately on a local filesystem, keep the encrypted original, and delete the export after migration. Interrupted exports may leave a hidden private staging folder. Do not open CSV files in a spreadsheet.")
        }
    }

    private var progressPage: some View {
        VStack(spacing: 0) {
            VStack(spacing: 16) {
                ProgressView().controlSize(.large)
                    .accessibilityLabel("Export in progress")
                Text("Exporting database…").font(.title2.weight(.semibold))
                Text("Unlocking the database and preparing your export.")
                    .foregroundStyle(.secondary).multilineTextAlignment(.center)
                Text(format.title).font(.callout).foregroundStyle(.secondary)
            }
            .padding(28)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            Divider()
            Label("On-device processing", systemImage: "lock.shield")
                .font(.callout).foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 22).padding(.vertical, 13)
        }
    }

    private func successPage(_ completed: CompletedExport) -> some View {
        VStack(spacing: 0) {
            VStack(spacing: 13) {
                Image(systemName: "checkmark.circle.fill")
                    .font(.system(size: 56, weight: .regular))
                    .foregroundStyle(.green).accessibilityHidden(true)
                Text("Export Successful").font(.title2.weight(.semibold))
                Text(completed.summary).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                HStack(spacing: 12) {
                    Image(systemName: "doc.fill")
                        .font(.system(size: 26)).foregroundStyle(Color.accentColor)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(completed.destination.lastPathComponent)
                            .font(.headline).lineLimit(1).truncationMode(.middle)
                        Text(completed.format.title).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                }
                .padding(12)
                .frame(maxWidth: 380)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 12))
                .accessibilityElement(children: .combine)
                Label("Your exported file is unencrypted.", systemImage: "exclamationmark.triangle")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(24)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            Divider()
            HStack {
                Button("New Export") { newExport() }
                Spacer()
                Button("Show in Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([completed.destination])
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 22).padding(.vertical, 13)
        }
    }

    private func failurePage(_ message: String) -> some View {
        VStack(spacing: 0) {
            VStack(spacing: 14) {
                Image(systemName: "xmark.circle.fill")
                    .font(.system(size: 56, weight: .regular))
                    .foregroundStyle(.red).accessibilityHidden(true)
                Text("Export Failed").font(.title2.weight(.semibold))
                Text(message).font(.body).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(14).frame(maxWidth: 380)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: 12))
                Text("Your original database has not been modified.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(24)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            Divider()
            HStack {
                Button("New Export") { newExport() }
                Spacer()
                Button("Try Again") {
                    clearPassword()
                    navigate(.configure)
                    if !keyOnly { passwordFocused = true }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 22).padding(.vertical, 13)
        }
    }

    private func clearPassword() {
        password = ""
        reveal = false
        passwordFocused = false
    }

    private func newExport() {
        clearPassword()
        database = nil
        keyfile = nil
        keyOnly = false
        advanced = false
        format = ExportFormat.all[0]
        dragging = false
        showWarning = false
        navigate(.configure)
    }
    private var emptyState: some View {
        VStack(spacing: 12) {
            Image(nsImage: NSApplication.shared.applicationIconImage)
                .resizable().interpolation(.high).frame(width: 88, height: 88)
                .accessibilityHidden(true)
            Text("Open a KeePass database").font(.title2.weight(.semibold))
            Text("Choose a .kdbx file or drop one here.")
                .foregroundStyle(.secondary)
            Button("Choose Database…") { chooseDatabase() }
                .controlSize(.large).buttonStyle(.borderedProminent)
                .keyboardShortcut("o", modifiers: .command)
                .padding(.top, 5)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(30)
        .background(dragging ? Color.accentColor.opacity(0.08) : Color.clear)
        .dropDestination(for: URL.self) { urls, _ in accept(urls.first) } isTargeted: { dragging = $0 }
    }
    private func editor(_ url: URL) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                Image(nsImage: NSWorkspace.shared.icon(forFile: url.path))
                    .resizable().frame(width: 42, height: 42)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(url.lastPathComponent).font(.headline).lineLimit(1).truncationMode(.middle)
                    Text("KeePass database · encrypted").font(.caption).foregroundStyle(.secondary)
                }.help(url.path)
                Spacer(minLength: 8)
                Button("Change…") { chooseDatabase() }.controlSize(.regular)
                    .keyboardShortcut("o", modifiers: .command)
            }
            .padding(.vertical, 4)
            .background(dragging ? Color.accentColor.opacity(0.08) : Color.clear)
            .dropDestination(for: URL.self) { urls, _ in accept(urls.first) } isTargeted: { dragging = $0 }
            Divider()
            Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 13) {
                GridRow {
                    Text("Password:").gridColumnAlignment(.trailing)
                    HStack(spacing: 8) {
                        Group {
                            if reveal { TextField("Master password", text: $password) }
                            else { SecureField("Master password", text: $password) }
                        }
                        .textFieldStyle(.roundedBorder).focused($passwordFocused)
                        .disabled(keyOnly)
                        Button { reveal.toggle() } label: { Image(systemName: reveal ? "eye.slash" : "eye") }
                            .buttonStyle(.borderless).help(reveal ? "Hide password" : "Show password")
                            .accessibilityLabel(reveal ? "Hide password" : "Show password").disabled(keyOnly)
                    }
                    .controlSize(.large)
                }
                GridRow {
                    Text("Export as:")
                    Picker("Export as", selection: $format) {
                        ForEach(ExportFormat.all) { item in Text(item.title).tag(item) }
                    }.labelsHidden().pickerStyle(.menu).controlSize(.large)
                }
                GridRow {
                    Color.clear.frame(width: 1, height: 1)
                    Text(format.detail).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            DisclosureGroup("Authentication options", isExpanded: $advanced) {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text(keyfile?.lastPathComponent ?? "No key file selected")
                            .foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Button("Choose Key File…") { chooseKey() }
                        if keyfile != nil { Button { keyfile = nil; keyOnly = false } label: { Image(systemName: "xmark.circle.fill") }.buttonStyle(.borderless).help("Remove key file") }
                    }
                    Toggle("Use key file only", isOn: $keyOnly).toggleStyle(.checkbox)
                        .onChange(of: keyOnly) { _, new in if new { password = ""; reveal = false } }
                }.padding(.top, 9).padding(.leading, 14)
            }.font(.callout)
            Spacer(minLength: 4)
            Label("Exports are not encrypted.", systemImage: "exclamationmark.triangle")
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding(.horizontal, 22).padding(.top, 15).padding(.bottom, 13)
    }
    @discardableResult private func accept(_ url: URL?) -> Bool {
        guard configuring, let url, url.isFileURL, url.pathExtension.lowercased() == "kdbx" else { return false }
        database = url; keyfile = nil; keyOnly = false; clearPassword(); advanced = false
        return true
    }
    private func chooseDatabase() {
        guard configuring else { return }
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false; panel.allowsMultipleSelection = false
        if let type = UTType(filenameExtension: "kdbx") { panel.allowedContentTypes = [type] }
        if panel.runModal() == .OK { accept(panel.url) }
    }
    private func chooseKey() {
        guard configuring else { return }
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false; panel.allowsMultipleSelection = false
        if panel.runModal() == .OK { keyfile = panel.url }
    }
    private func saveAndExport() {
        guard ready, let database else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = database.deletingPathExtension().lastPathComponent + "-export." + format.ext
        if let type = UTType(filenameExtension: format.ext) { panel.allowedContentTypes = [type] }
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        guard destination.pathExtension.lowercased() == format.ext,
              !FileManager.default.fileExists(atPath: destination.path) else {
            clearPassword()
            navigate(.failure("Choose a new filename with the correct extension. Existing files are never overwritten."))
            return
        }
        let selectedFormat = format
        let request = ExportRequest(source: database.path, keyfile: keyfile?.path, password: keyOnly ? nil : password, output: destination.path, mode: selectedFormat.id)
        clearPassword()
        navigate(.exporting)
        Task { @MainActor in
            do {
                let response = try await Task.detached(priority: .userInitiated) { try Engine.run(request) }.value
                if response.ok {
                    navigate(.success(CompletedExport(destination: destination, format: selectedFormat, active: response.active, total: response.total, groups: response.groups)))
                } else {
                    navigate(.failure(response.message ?? "Could not complete the export."))
                }
            } catch {
                navigate(.failure("The bundled export engine could not finish. No secret-bearing diagnostics were saved."))
            }
        }
    }
}

private struct ExporterApp: App {
    var body: some Scene {
        Window("KDBX Exporter", id: "exporter") { ExportView() }
            .windowResizability(.contentSize)
            .defaultSize(width: 550, height: 400)
            .defaultPosition(.center)
            .commands { CommandGroup(replacing: .newItem) { } }
    }
}

// CI-only invocation uses stdin, not command-line credentials.
if CommandLine.arguments.dropFirst().first == "--export-json" {
    do {
        let request = try JSONDecoder().decode(ExportRequest.self, from: FileHandle.standardInput.readDataToEndOfFile())
        let reply = try Engine.run(request)
        FileHandle.standardOutput.write(try JSONEncoder().encode(reply))
    } catch { exit(1) }
} else { ExporterApp.main() }
