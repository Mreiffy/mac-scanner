import Foundation
import StoreKitTest
import StoreKit
import AppKit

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
        let workspace = try XCTUnwrap(Workspace.testHost)
        let plans = workspace.plans
        plans.start()
        for _ in 0..<4 {
            try await Task.sleep(for:.milliseconds(500))
            await plans.load()
            if !plans.products.isEmpty { break }
        }
        let ids = Set(plans.products.map(\.id))
        XCTAssertEqual(ids, Set(Plans.names.keys))
        XCTAssertEqual(plans.products.filter(\.isFamilyShareable).map(\.id),["io.github.mreiffy.fernwatch.family.annual"])
        XCTAssertFalse(plans.active)
        let id = "io.github.mreiffy.fernwatch.pro.annual"
        // Never start checkout outside Xcode’s local simulator.
        guard case .verified(let app) = try await AppTransaction.shared,
              app.environment == .xcode else { XCTFail("Expected Xcode StoreKit testing"); return }
        let product = try XCTUnwrap(plans.products.first { $0.id == id })
        XCTAssertEqual(product.price, Decimal(19))
        let intro = try XCTUnwrap(product.subscription?.introductoryOffer)
        XCTAssertEqual(intro.paymentMode, .freeTrial)
        XCTAssertEqual(intro.periodCount, 1)
        XCTAssertTrue((intro.period.unit == .week && intro.period.value == 2) ||
                      (intro.period.unit == .day && intro.period.value == 14))
        XCTAssertEqual(plans.products.first(where: { $0.isFamilyShareable })?.price, Decimal(39))
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:true)
        defer { try? FileManager.default.removeItem(at:folder) }
        try Data("Safe notes".utf8).write(to:folder.appendingPathComponent("SKILL.md"))
        workspace.startAI(in:folder)
        XCTAssertFalse(workspace.monitoring)
        await plans.buy(product)
        try await waitFor(plans,true)
        guard case .verified(let trial) = await Transaction.latest(for:id),
              trial.environment == .xcode, trial.offerType == .introductory else {
            XCTFail("The Xcode purchase did not start a trial"); return
        }
        workspace.startAI(in:folder)
        for _ in 0..<20 where workspace.checkingAI { try await Task.sleep(for:.milliseconds(100)) }
        XCTAssertEqual(workspace.aiBaseline?.files.count, 1)
        XCTAssertTrue(workspace.monitoring)
        XCTAssertFalse(Lifetime().applicationShouldTerminateAfterLastWindowClosed(NSApp))
        try Data("Revised notes".utf8).write(to:folder.appendingPathComponent("SKILL.md"))
        workspace.checkAI()
        for _ in 0..<20 where workspace.checkingAI { try await Task.sleep(for:.milliseconds(100)) }
        XCTAssertEqual(workspace.aiComparison.changes.count, 1)
        XCTAssertTrue(workspace.needsReview)
        workspace.acceptComparison(try XCTUnwrap(workspace.aiReport?.time))
        XCTAssertTrue(workspace.aiComparison.changes.isEmpty)
        try session.expireSubscription(productIdentifier:id)
        try await waitFor(plans,false)
        XCTAssertFalse(workspace.monitoring)
        XCTAssertNil(workspace.aiReport)
        XCTAssertTrue(Lifetime().applicationShouldTerminateAfterLastWindowClosed(NSApp))
        XCTAssertNil(workspace.aiBaseline)
        let monthly = try XCTUnwrap(plans.products.first { $0.id.hasSuffix(".monthly") })
        await plans.buy(monthly)
        try await waitFor(plans,true)
        guard case .verified(let transaction) = await Transaction.latest(for:monthly.id),
              transaction.environment == .xcode else { XCTFail("Expected a simulated transaction"); return }
        try session.refundTransaction(identifier:UInt(transaction.id))
        try await waitFor(plans,false)
        print("Verified three local products, local 14-day offer, AI watch, expiration and refund.")
    }

    @MainActor func waitFor(_ plans: Plans,_ target: Bool) async throws {
        for _ in 0..<20 {
            try await Task.sleep(for:.milliseconds(200))
            await plans.refresh()
            if plans.active == target { return }
        }
        XCTFail("Expected subscription access \(target). \(plans.message)")
    }
}
