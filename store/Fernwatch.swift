import SwiftUI
import StoreKit

@main
@MainActor
struct Fernwatch: App {
    @NSApplicationDelegateAdaptor(Lifetime.self) var appDelegate
    @StateObject private var model = Workspace()
    @Environment(\.openWindow) private var openWindow

    private func show(_ page: Workspace.Page) {
        model.page = page
        if page == .reports { model.selected = nil }
        openWindow(id:"main")
        NSApp.activate(ignoringOtherApps:true)
    }

    var body: some Scene {
        Window("Fernwatch",id:"main") {
            #if DEBUG
            if NSClassFromString("XCTestCase") == nil { WorkspaceView(model:model,plans:model.plans) }
            #else
            WorkspaceView(model:model,plans:model.plans)
            #endif
        }.defaultSize(width:930,height:625).windowResizability(.contentMinSize)
        MenuBarExtra("Fernwatch", systemImage:model.needsReview ? "exclamationmark.shield" : "shield",
                     isInserted:Binding(get:{ model.monitoring },set:{ visible in
            // SwiftUI also writes the initial hidden state during rendering.
            // Only a transition from an active watch can remove the icon.
            guard !visible, model.monitoring else { return }
            Task { @MainActor in
                if model.monitoring { model.stopAll() }
            }
        })) {
            Button("Open Fernwatch") { show(.scan) }
            if model.aiFolder != nil {
                Button("AI changes · " + String(model.aiComparison.changes.count)) { show(.pro) }
            }
            if model.folder != nil { Button("Folder watch · " + String(model.waiting) + " queued") { show(.pro) } }
            Button("Recent scans") { show(.reports) }
            Divider()
            Button("Stop watching") { show(.pro); model.stopAll() }
            Button("Quit Fernwatch and stop monitoring") { NSApp.terminate(nil) }
        }
    }
}

private let pine = Color(red:0.09,green:0.23,blue:0.18)
private let leaf = Color(red:0.13,green:0.36,blue:0.24)
private let paper = Color(red:0.965,green:0.974,blue:0.955)
private let accent = Color(red:0.83,green:0.92,blue:0.71)

private struct PrimaryAction: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.headline).foregroundStyle(.white)
            .padding(.horizontal,16).padding(.vertical,11)
            .background(configuration.isPressed ? pine : leaf, in:RoundedRectangle(cornerRadius:10))
    }
}

struct Card<Content: View>: View {
    @ViewBuilder let content: () -> Content
    var body: some View {
        VStack(alignment:.leading,spacing:14) { content() }
            .padding(22).frame(maxWidth:.infinity,alignment:.leading)
            .background(.white,in:RoundedRectangle(cornerRadius:18))
            .overlay(RoundedRectangle(cornerRadius:18).stroke(pine.opacity(0.13)))
    }
}

private struct NotePages<Content: View>: View {
    let items: [ScanNote]
    @ViewBuilder let row: (ScanNote) -> Content
    @State private var page = 0
    private let size = 25

    @ViewBuilder private var controls: some View {
        if items.count > size {
            HStack {
                Button("Previous") { page -= 1 }.disabled(page == 0)
                Picker("Show",selection:$page) {
                    ForEach(0..<((items.count + size - 1) / size),id:\.self) { i in
                        Text("\(i * size + 1)–\(min(items.count,(i + 1) * size)) of \(items.count)").tag(i)
                    }
                }.fixedSize()
                Button("Next") { page += 1 }.disabled((page + 1) * size >= items.count)
            }
        }
    }

    var body: some View {
        controls
        ForEach(items.dropFirst(page * size).prefix(size)) { item in row(item) }
        controls
    }
}

struct WorkspaceView: View {
    @ObservedObject var model: Workspace
    @ObservedObject var plans: Plans
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var policy = false

    var body: some View {
        HStack(spacing:0) {
            sidebar
            VStack(spacing:0) {
                HStack {
                    Text(model.page.rawValue).font(.headline)
                    Spacer()
                    if model.verifying { Text("Verifying file…").foregroundStyle(leaf) }
                    if let running = model.running {
                        Button {
                            model.page = .scan
                        } label:{
                            HStack {
                                ProgressView().controlSize(.small)
                                Text(running.status)
                            }
                        }.buttonStyle(.plain)
                    } else if let last = model.results.first {
                        Button(last.report.summary) { open(last) }.buttonStyle(.link)
                    } else {
                        Label("On this Mac",systemImage:"lock").foregroundStyle(leaf)
                    }
                }.padding(.horizontal,28).frame(height:52).background(.white)
                Divider()
                ScrollView {
                    VStack(alignment:.leading,spacing:18) {
                        switch model.page {
                        case .scan: scanner
                        case .reports: reports
                        case .vault: vault
                        case .pro: monitor
                        }
                    }.frame(maxWidth:770,alignment:.leading).padding(28).frame(maxWidth:.infinity)
                }.id(model.page)
                Text("Version " + (Bundle.main.object(forInfoDictionaryKey:"CFBundleShortVersionString") as? String ?? ""))
                    .font(.caption).foregroundStyle(.secondary).frame(maxWidth:.infinity,alignment:.trailing)
                    .padding(.trailing,16).padding(.bottom,8)
            }.background(paper)
        }.frame(minWidth:760,minHeight:520).tint(leaf).preferredColorScheme(.light)
        .sheet(isPresented:$model.showingChecks) { ReviewPanel(privacy:policy) { model.showingChecks = false } }
        .alert("Move to quarantine?",isPresented:present($model.pendingHold),presenting:model.pendingHold) { item in
            Button("Cancel",role:.cancel) {}
            Button("Move to quarantine") { model.hold(item) }
        } message:{ item in Text("Move this file into private app storage and remove it from its current folder?\n\n" + display(item.url)) }
        .alert("Restore a detected file?",isPresented:present($model.pendingRestore),presenting:model.pendingRestore) { item in
            Button("Cancel",role:.cancel) {}
            Button("Choose original folder…",role:.destructive) { model.restore(item) }
        } message:{ item in Text("The file may still be harmful. Restore only if you trust it. No existing file will be replaced.\n\n" + display(item.original)) }
        .alert("Action needs attention",isPresented:present($model.issue)) { Button("OK") {} }
            message:{ Text(model.issue ?? "") }
        .alert("New or changed connections",isPresented:present($model.connectionNames),presenting:model.connectionNames) { _ in
            Button("Done") {}
        } message:{ names in
            Text(verbatim:names + "\n\nNames come from settings. Publisher and actual access are unknown. Disable unfamiliar connections in your AI app and restart it.")
        }
        .alert("Use this check for comparison?",isPresented:present($model.pendingComparison),presenting:model.pendingComparison) { date in
            Button("Cancel",role:.cancel) {}
            Button("Use this check") { model.acceptComparison(date) }
        } message:{ _ in Text("Changes will be compared with this check until you stop watching or quit. Permission warnings stay visible.") }
        .task { plans.start() }
        .onChange(of:scenePhase) { _, phase in if phase == .active { Task { await plans.refresh() } } }
    }

    private func present<T>(_ value: Binding<T?>) -> Binding<Bool> {
        Binding(get:{ value.wrappedValue != nil },set:{ if !$0 { value.wrappedValue = nil } })
    }

    private func display(_ url: URL) -> String {
        url.path.unicodeScalars.map { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator:
                return "\\u{" + String(scalar.value,radix:16) + "}"
            default: return scalar == "\\" ? "\\\\" : String(scalar)
            }
        }.joined()
    }

    private func open(_ item: Workspace.Record) {
        model.selected = item
        model.page = .reports
    }

    private func local(_ privacy: Bool = false) {
        policy = privacy
        model.showingChecks = true
    }

    private var sidebar: some View {
        VStack(alignment:.leading,spacing:7) {
            Label("Fernwatch",systemImage:"leaf.fill").font(.system(size:22,weight:.semibold,design:.serif))
                .foregroundStyle(accent).padding(.bottom,28).padding(.leading,7)
            ForEach(Workspace.Page.allCases,id:\.self) { page in
                Button {
                    model.page = page
                    if page == .scan || page == .reports { model.selected = nil }
                } label:{
                    HStack {
                        Image(systemName:page.icon).frame(width:20).foregroundStyle(accent)
                        Text(page.rawValue)
                        Spacer()
                        if page == .vault && !model.held.isEmpty { Text("\(model.held.count)") }
                        if page == .pro { Text(model.monitoring ? "On" : "Pro").font(.caption.bold()).foregroundStyle(accent) }
                    }.padding(10).background(.white.opacity(page == model.page ? 0.14 : 0),in:RoundedRectangle(cornerRadius:9))
                        .contentShape(Rectangle())
                }.accessibilityAddTraits(page == model.page ? .isSelected : [])
            }
            Divider().overlay(.white.opacity(0.18)).padding(.vertical,8)
            Button { local() } label:{ Label("Links & extensions",systemImage:"link").padding(9) }
            Spacer()
            Button { local(true) } label:{ Label("Privacy & data",systemImage:"hand.raised").padding(9) }
        }.buttonStyle(.plain).font(.system(size:14,weight:.medium)).frame(width:173)
            .padding(.horizontal,14).padding(.vertical,28).background(pine).foregroundStyle(.white)
    }

    private func heading(_ title: String) -> some View {
        Text(title).font(.system(size:35,weight:.medium,design:.serif)).foregroundStyle(pine)
    }

    @ViewBuilder private var scanner: some View {
        if let running = model.running {
            Card {
                heading(running.status)
                ProgressView().accessibilityLabel(running.status)
                if running.status == "Checking definitions" { Text("FreshClam checks three databases. The first download can take a few minutes.").foregroundStyle(.secondary) }
                if !running.latest.isEmpty { Text(running.latest).lineLimit(1).truncationMode(.middle) }
                metrics(running)
                Button(model.cancelling ? "Cancelling…" : "Cancel scan") {
                    model.cancelling = true
                    Lifetime.cancel?()
                }.disabled(model.cancelling)
            }
            Text("You can review earlier scans and check links while this runs.").foregroundStyle(.secondary)
        } else if let record = model.selected {
            Button("New scan") { model.selected = nil }.buttonStyle(.link)
            result(record.report)
        } else {
            Card {
                HStack(spacing:10) {
                    VStack(alignment:.leading,spacing:14) {
                        heading("Check your files")
                        Text("Choose files or folders to scan for known malware. ClamAV updates its definitions first.")
                            .foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                        Button { model.choose() } label:{ Label("Choose files or folders…",systemImage:"folder") }
                            .buttonStyle(PrimaryAction()).keyboardShortcut("o")
                    }.frame(maxWidth:.infinity,alignment:.leading)
                    if let url = Bundle.main.url(forResource:"folder",withExtension:"webp"), let art = NSImage(contentsOf:url) {
                        Image(nsImage:art).resizable().scaledToFit().frame(maxWidth:180,maxHeight:170).accessibilityHidden(true)
                    }
                }
                Divider()
                Label("Your files stay on this Mac. Nothing is moved without your approval.",systemImage:"lock")
                    .foregroundStyle(leaf).font(.callout)
            }
            Text("Before you install").font(.title3.bold())
            Card {
                Label("AI skills & settings",systemImage:"sparkles").font(.headline)
                Text("Check an unpacked skill folder, Markdown instructions or MCP settings. Review commands and permissions before enabling tools.").foregroundStyle(.secondary)
                Button("Choose skill files…") { model.choose() }
                Divider()
                Button("Review a link or extension…") { local() }.buttonStyle(.link)
            }
            Text("Only selected locations are scanned. These checks can miss threats and do not block access to files.").foregroundStyle(.secondary)
        }
    }

    private func metrics(_ report: Report) -> some View {
        HStack {
            metric("Checked",report.checked)
            metric("Detections",report.matches)
            metric("Review",report.reviews)
            metric("Skipped",report.skipped)
        }
    }

    private func metric(_ label: String, _ amount: Int) -> some View {
        VStack(alignment:.leading,spacing:2) {
            Text(amount,format:.number).font(.title2.monospacedDigit().bold()).contentTransition(.numericText())
            Text(label).font(.callout).foregroundStyle(.secondary)
        }.frame(maxWidth:.infinity,alignment:.leading).animation(reduceMotion ? nil : .default,value:amount)
    }

    @ViewBuilder private func result(_ r: Report) -> some View {
        Card {
            heading(r.summary)
            metrics(r)
            if !r.daily.isEmpty { Text("ClamAV daily \(r.daily) · AI rules bundled with the app").foregroundStyle(.secondary) }
            if r.skipped > 0 { Text("Some items could not be inspected. Review the reasons below.").foregroundStyle(.orange) }
        }
        noteList("Detections",r.findings,r.matches)
        noteList("AI settings and instructions to review",r.warnings,r.reviews)
        noteList("Skipped items",r.gaps,r.skipped)
    }

    @ViewBuilder private func noteList(_ title: String, _ items: [ScanNote], _ count: Int, reveal: Bool = false) -> some View {
        if !items.isEmpty {
            Card {
                Text(title).font(.headline)
                NotePages(items:items) { item in
                    Text(item.title).bold()
                    Text(display(item.url)).textSelection(.enabled).font(.callout).foregroundStyle(.secondary)
                    if reveal { HStack { identify(item.url); revealFile(item.url) } }
                    if let stamp = item.identity {
                        if model.held.contains(where:{ $0.identity == stamp }) { Text("In quarantine") }
                        else { Button("Quarantine…") { model.pendingHold = item }.disabled(model.verifying) }
                    }
                    Divider()
                }.id(items.first?.id)
                if count > items.count { Text("Showing \(items.count) of \(count) items.") }
            }
        }
    }

    private var reports: some View {
        VStack(alignment:.leading,spacing:12) {
            heading("Recent scans")
            if let selected = model.selected {
                Button("All reports") { model.selected = nil }.buttonStyle(.link)
                result(selected.report)
            } else {
                Text("Up to 30 reports stay in memory until you quit.").foregroundStyle(.secondary)
                if model.results.isEmpty { Card { Text("Your first report will appear here.") } }
                ForEach(model.results) { item in
                    Card {
                        Text(item.automatic ? "Folder watch" : "Your selection").foregroundStyle(.secondary)
                        Text(item.date.formatted())
                        Button(item.report.summary) { open(item) }.buttonStyle(.link)
                    }
                }
            }
        }
    }

    private var vault: some View {
        VStack(alignment:.leading,spacing:14) {
            heading("Quarantine")
            Text("Files stay in private app storage on this Mac. Restore anything you need before deleting the app or its data.").foregroundStyle(.secondary)
            if model.held.isEmpty { Card { Label("No files in quarantine",systemImage:"lock.shield") } }
            ForEach(model.held) { file in
                Card {
                    Text(file.signature).font(.headline)
                    Text(display(file.original)).textSelection(.enabled)
                    Button("Restore…") { model.pendingRestore = file }.disabled(model.verifying)
                }
            }
        }
    }

    @ViewBuilder private func identify(_ file: URL) -> some View {
        if model.aiReport?.canIdentify(file,since:model.aiBaseline) == true {
            Button("Show names…") { model.identify(file) }
                .buttonStyle(.borderedProminent).disabled(model.checkingAI || model.identifyingAI)
        }
    }

    private func revealFile(_ file: URL) -> some View {
        Button("Show in Finder") {
            // Select the entry, never launch it. A removed file can only be
            // reviewed by returning to its containing folder.
            let target = FileManager.default.fileExists(atPath:file.path) ? file : file.deletingLastPathComponent()
            NSWorkspace.shared.activateFileViewerSelecting([target])
        }.help("Select the file or its folder without opening the file")
    }

    private func quantity(_ count: Int, _ name: String) -> String {
        String(count) + " " + name + (count == 1 ? "" : "s")
    }

    private func changes(_ review: AIReview, _ comparison: AIReview.Comparison) -> some View {
        VStack(alignment:.leading,spacing:10) {
            if let first = comparison.changes.first {
                VStack(alignment:.leading,spacing:8) {
                    Label(first.title,systemImage:"exclamationmark.circle").font(.headline).foregroundStyle(pine)
                    Text(display(first.url)).font(.callout).textSelection(.enabled)
                    Text("Check that you expected this change before using the tool.")
                    HStack {
                        identify(first.url)
                        revealFile(first.url)
                        if comparison.changes.count > 1 {
                            Text(quantity(comparison.changes.count - 1,"more change") + " below").font(.callout)
                        }
                    }
                }.padding(14).frame(maxWidth:.infinity,alignment:.leading)
                    .background(Color(red:1,green:0.96,blue:0.85),in:RoundedRectangle(cornerRadius:12))
            } else if review.incomplete == 0 {
                if review.files.isEmpty {
                    Text("No supported files found. Choose a folder with Markdown or MCP settings.")
                } else if let warning = comparison.warnings.first {
                    Label("Review before using",systemImage:"exclamationmark.circle").bold()
                    Text(warning.title)
                    Text(display(warning.url)).font(.callout).textSelection(.enabled)
                    revealFile(warning.url)
                } else {
                    Label("No changes or matching warnings",systemImage:"checkmark.circle").foregroundStyle(leaf)
                }
            }
            if review.incomplete > 0 {
                Label("Check incomplete. Only readable files can be compared. Review skipped items below.",systemImage:"exclamationmark.triangle")
                    .foregroundStyle(Color(red:0.51,green:0.27,blue:0.04))
            }
            Text([quantity(review.files.count,"file"),quantity(comparison.connections,"connection"),
                  quantity(comparison.changes.count,"change")].joined(separator:" · ")).font(.headline)
            if let baseline = model.aiBaseline {
                Text((baseline.incomplete == 0 ? "Compared with " : "Partial comparison from ") + baseline.time.formatted())
                    .font(.callout).foregroundStyle(.secondary)
            }
            if !comparison.changes.isEmpty && review.incomplete == 0 {
                Button("Use this check for comparison…") { model.pendingComparison = review.time }.disabled(model.checkingAI || model.identifyingAI)
            }
        }
    }

    private var monitor: some View {
        VStack(alignment:.leading,spacing:16) {
            heading("Folder watch")
            Text(model.monitoring ? "Watching from the menu bar. Quit to stop. Choose folders again after relaunch." :
                    "Fernwatch Pro keeps checking your folders when you close this window. Quit to stop.").foregroundStyle(.secondary)
            Card {
                HStack {
                    Label("AI changes",systemImage:"sparkles").font(.title3.bold())
                    Spacer()
                    if plans.active && model.aiFolder != nil {
                        Button(model.checkingAI || model.identifyingAI ? "Checking…" : "Check now") { model.checkAI() }.disabled(model.checkingAI || model.identifyingAI)
                        Button("Stop AI watch") { model.stopAI() }
                    }
                }
                if plans.active, let folder = model.aiFolder {
                    VStack(alignment:.leading,spacing:4) {
                        Text(display(folder)).textSelection(.enabled)
                        if let review = model.aiReport {
                            Text("Checked " + review.time.formatted() + " · Every minute").font(.callout).foregroundStyle(.secondary)
                        }
                    }
                    if let review = model.aiReport { changes(review,model.aiComparison) }
                } else {
                    Text("Watch a skills or project folder for new connections, permission changes and edited instructions. Checks run locally every minute, including subfolders.")
                    if plans.active {
                        Button("Choose AI folder…") { model.chooseAI() }.buttonStyle(.borderedProminent)
                    }
                }
                Text("Bundled rules check settings and text. No tools run or get blocked. Use Scanner for malware checks.").font(.callout).foregroundStyle(.secondary)
                DisclosureGroup("Which files are checked?") {
                    Text("Markdown, MDC, mcp.json, .mcp.json, Claude Desktop JSON, settings.json, settings.local.json and hooks.json. Up to six folder levels, 3,000 entries, 2 MiB per file and 32 MiB total. Links and cloud placeholders are skipped.").font(.callout).foregroundStyle(.secondary)
                }
            }
            if let ai = model.aiReport {
                let comparison = model.aiComparison
                let summarizedWarning = comparison.changes.isEmpty && ai.incomplete == 0
                noteList("More changes",Array(comparison.changes.dropFirst()),max(0,comparison.changes.count - 1),reveal:true)
                let warnings = summarizedWarning ? Array(comparison.warnings.dropFirst()) : comparison.warnings
                noteList("Review before using",warnings,warnings.count,reveal:true)
                noteList("AI items not fully checked",ai.gaps,ai.incomplete)
            }
            Card {
                Label("New files",systemImage:"folder.badge.gearshape").font(.title3.bold())
                Text("Scan new and changed files directly inside one folder. A folder event schedules two observations at least 1.5 seconds apart. A periodic check catches missed events.")
                Text("Existing files are checked only after a change. Subfolders, hidden files and common partial downloads are skipped. Files can still open before a check finishes.").foregroundStyle(.secondary)
                if plans.active {
                    if let folder = model.folder {
                        Text(display(folder)).textSelection(.enabled)
                        if model.waiting > 0 { Text("\(model.waiting) waiting for the current scan") }
                        if !model.retries.pending.isEmpty, let due = model.retries.retryAt {
                            Text("\(model.retries.pending.count) waiting for a retry. Next check around \(due.formatted(date:.abbreviated,time:.shortened)). Keep Fernwatch open.")
                        }
                        if !model.retries.exhausted.isEmpty {
                            Text("\(model.retries.exhausted.count) still unchecked after three retries. Scan these files manually.").foregroundStyle(.orange)
                        }
                        Button("Stop watching") { model.stopWatching() }
                    } else {
                        Button("Choose folder to watch…") { model.choose(watch:true) }.buttonStyle(.borderedProminent)
                    }
                }
            }
            Card {
                Label("Fernwatch Pro",systemImage:"leaf").font(.title3.bold())
                if !plans.active {
                    ForEach(plans.products, id:\.id) { product in
                        Button {
                            Task { await plans.buy(product) }
                        } label:{
                            HStack {
                                Text(Plans.names[product.id] ?? product.displayName)
                                Spacer()
                                Text(product.displayPrice + (product.id.hasSuffix(".monthly") ? " / month" : " / year"))
                            }.padding(6)
                        }.buttonStyle(.borderedProminent).disabled(plans.pending)
                        if let intro = product.subscription?.introductoryOffer,
                           intro.paymentMode == .freeTrial, intro.periodCount == 1,
                           (intro.period.unit == .week && intro.period.value == 2 ||
                            intro.period.unit == .day && intro.period.value == 14) {
                            Text("Eligible subscribers can try \(Plans.names[product.id] ?? product.displayName) for 14 days free. Apple confirms eligibility at checkout. Then \(product.displayPrice) per \(product.id.hasSuffix(".monthly") ? "month" : "year") until cancelled.")
                                .font(.callout)
                        }
                    }
                    if plans.products.contains(where:{ $0.id.contains(".family.") }) {
                        Text("Family annual includes Apple Family Sharing. Each person chooses their own folders.").font(.callout)
                    }
                    if plans.products.isEmpty && !plans.pending { Button("Reload plans") { Task { await plans.load() } } }
                }
                if plans.active { Text("Your plan includes AI changes and new file checks.") }
                if plans.pending { ProgressView().controlSize(.small) }
                if !plans.message.isEmpty { Text(plans.message) }
            }
            Text("Payment is charged to your Apple Account. Subscriptions renew automatically unless cancelled at least 24 hours before the end of the current period. Scans, quarantine and restore remain available without a subscription.").font(.callout).foregroundStyle(.secondary)
            HStack {
                Button("Restore purchases") { Task { await plans.restore() } }.disabled(plans.pending)
                Link("Manage",destination:URL(string:"https://apps.apple.com/account/subscriptions")!)
                Button("Privacy") { local(true) }
                Link("Terms",destination:URL(string:"https://www.apple.com/legal/internet-services/itunes/dev/stdeula/")!)
            }.buttonStyle(.link)
        }.task { await plans.load() }
    }
}
