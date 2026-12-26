import SwiftUI
struct ContentView: View {
    @State private var blockChatbots = true
    @State private var blockTrackers = true
    var body: some View {
        NavigationStack {
            Form {
                Section("Aegis — Block AI Everywhere") {
                    Text("AI gets no data to learn on.")
                    Toggle("Block AI chatbots", isOn: $blockChatbots)
                    Toggle("Block AI trackers", isOn: $blockTrackers)
                }
                Section("Honest limits") {
                    Text("Aegis cannot remove AI inside closed apps or detect all AI content.")
                }
            }.navigationTitle("Aegis")
        }
    }
}
