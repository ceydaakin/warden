import SwiftUI

@main
struct WardenApp: App {
    @StateObject private var store = WardenStore()

    var body: some Scene {
        MenuBarExtra {
            PanelView().environmentObject(store)
        } label: {
            // Filled shield when something can be cleaned or the Mac is strained.
            Image(systemName: store.cleanable.isEmpty && !store.hasWarnings ? "shield" : "shield.lefthalf.filled")
        }
        .menuBarExtraStyle(.window)
    }
}
