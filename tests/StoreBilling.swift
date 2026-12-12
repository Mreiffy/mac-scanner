import Foundation
import StoreKitTest
import StoreKit

import XCTest
@testable import Fernwatch

final class BillingTests: XCTestCase {
    @MainActor func testStoreKitAccess() async throws {
        let config = try XCTUnwrap(Bundle(for:BillingTests.self).url(forResource:"Fernwatch",withExtension:"storekit"))
        let session = try SKTestSession(contentsOf:config)
        session.resetToDefaultState()
        session.disableDialogs = true
        session.clearTransactions()
        defer { session.clearTransactions(); session.resetToDefaultState() }
        let plans = Plans()
        for _ in 0..<4 {
            try await Task.sleep(for:.milliseconds(500))
            await plans.load()
            if !plans.products.isEmpty { break }
        }
        let ids = Set(plans.products.map(\.id))
        XCTAssertEqual(ids, Set(Plans.names.keys))
        XCTAssertFalse(plans.active)
        let id = "io.github.mreiffy.fernwatch.pro.annual"
        // Never start checkout outside Xcode’s local simulator.
        guard case .verified(let app) = try await AppTransaction.shared,
              app.environment == .xcode else { XCTFail("Expected Xcode StoreKit testing"); return }
        let product = try XCTUnwrap(plans.products.first { $0.id == id })
        await plans.buy(product)
        XCTAssertTrue(plans.active, plans.message)
        try await waitFor(plans,true)
        try session.expireSubscription(productIdentifier:id)
        try await waitFor(plans,false)
        print("Verified the three StoreKit products, simulated activation and expiration locally.")
    }

    @MainActor func waitFor(_ plans: Plans,_ target: Bool) async throws {
        for _ in 0..<20 {
            try await Task.sleep(for:.milliseconds(200))
            await plans.refresh()
            if plans.active == target { return }
        }
        throw NSError(domain:"Subscription did not reach expected state", code:3)
    }
}
