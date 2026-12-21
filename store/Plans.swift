import Foundation
import StoreKit

@MainActor
final class Plans: ObservableObject {
    static let names = [
        "io.github.mreiffy.fernwatch.pro.monthly":"Monthly",
        "io.github.mreiffy.fernwatch.pro.annual":"Annual",
        "io.github.mreiffy.fernwatch.family.annual":"Family annual"
    ]
    @Published private(set) var products = [Product]()
    @Published private(set) var active = false
    @Published private(set) var pending = false
    @Published private(set) var message = ""
    private var listener: Task<Void,Never>?
    private var revision = 0

    // Start only after the main view exists. A headless Xcode test host must
    // not contact StoreKit before SKTestSession has set its local storefront.
    func start() {
        guard listener == nil else { return }
        listener = Task { [weak self] in
            for await status in Transaction.updates {
                guard let self = self else { break }
                await self.apply(status)
            }
        }
        Task { await refresh() }
    }

    deinit { listener?.cancel() }

    static func permits(id: String, expires: Date?, revoked: Date?, upgraded: Bool, now: Date) -> Bool {
        guard names[id] != nil, let expires = expires else { return false }
        return expires > now && revoked == nil && !upgraded
    }

    private func permits(_ t: Transaction) -> Bool {
        t.productType == .autoRenewable && t.subscriptionGroupID != nil &&
        t.purchaseDate <= Date() && Self.permits(id:t.productID, expires:t.expirationDate,
            revoked:t.revocationDate, upgraded:t.isUpgraded, now:Date())
    }

    func refresh() async {
        revision += 1
        let thisCheck = revision
        var valid = false
        for await entry in Transaction.currentEntitlements {
            if case .verified(let transaction) = entry, permits(transaction) {
                valid = true
            }
        }
        // The entitlement sequence may lag an in-app purchase. Ask StoreKit for
        // the latest signed state per product and recheck all expiry conditions.
        if !valid {
            for id in Self.names.keys {
                if case .verified(let latest) = await Transaction.latest(for:id),
                   latest.productID == id, permits(latest) {
                    valid = true
                    break
                }
            }
        }
        if thisCheck == revision { active = valid }
    }

    func load() async {
        guard !pending else { return }
        pending = true
        defer { pending = false }
        do {
            let items = try await Product.products(for:Self.names.keys)
            products = items.filter { item in
                guard Self.names[item.id] != nil, let period = item.subscription?.subscriptionPeriod,
                      period.value == 1, period.unit == (item.id.hasSuffix(".monthly") ? .month : .year) else { return false }
                return !item.id.contains(".family.") || item.isFamilyShareable
            }
                .sorted { $0.price < $1.price }
            message = products.isEmpty ? "Plans are unavailable in this storefront. Manual checks remain available." : ""
        } catch { message = "Couldn’t load plans from the App Store. Try again later." }
    }

    private func apply(_ value: VerificationResult<Transaction>) async {
        guard case .verified(let transaction) = value, Self.names[transaction.productID] != nil else {
            message = "Apple couldn’t verify this transaction."
            return
        }
        await refresh()
        await transaction.finish()
        message = active ? "Choose an AI folder or a download folder to start monitoring." : "No active plan was found."
    }

    func buy(_ product: Product) async {
        guard !pending, !active, products.contains(where: { $0.id == product.id }) else { return }
        pending = true
        message = ""
        defer { pending = false }
        do {
            switch try await product.purchase() {
            case .success(let status): await apply(status)
            case .pending: message = "Awaiting purchase approval from Apple."
            case .userCancelled: break
            @unknown default: message = "Check your subscription status in the App Store."
            }
        } catch { message = "Couldn’t complete the purchase. Check your App Store account." }
    }

    func restore() async {
        guard !pending else { return }
        pending = true
        defer { pending = false }
        do {
            try await AppStore.sync()
            await refresh()
            message = active ? "Purchases restored." : "No active subscription was found."
        } catch { message = "Couldn’t restore purchases. Try again later." }
    }
}
