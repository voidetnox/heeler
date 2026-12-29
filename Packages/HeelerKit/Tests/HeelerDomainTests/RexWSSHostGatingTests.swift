import Foundation
import Testing

import HeelerCore
import HeelerDomain

@Suite("Rex WSS host")
struct RexWSSHostGatingTests {
    private let endpoint = RexWSSEndpoint("https://mac.tail1234.ts.net")!

    @Test func aWSSDraftIsValidWithoutSSHFields() throws {
        var draft = HostDraft.rexWSS()
        #expect(!draft.canSave(editing: nil))
        draft.rexWSSURL = "https://mac.tail1234.ts.net"
        #expect(draft.canSave(editing: nil))
        let host = try #require(draft.makeHost())
        #expect(host.rexWSS == endpoint)
        #expect(host.serverKind == .rex)
        #expect(host.username.isEmpty)
        #expect(!host.usesSSH)
    }

    @Test(arguments: ["", "mac.tail1234.ts.net", "http://mac.ts.net", "ssh://mac.ts.net", "https://u:p@mac.ts.net"])
    func aWSSDraftRefusesAnAddressThatIsNotHTTPSOrWSS(_ url: String) {
        var draft = HostDraft.rexWSS()
        draft.rexWSSURL = url
        #expect(!draft.isValid)
        #expect(draft.makeHost() == nil)
    }

    @Test func editingAWSSHostKeepsItsIdentityAndTakesANewURL() throws {
        let host = Host.rexWSS(name: "Mac", endpoint: endpoint)
        var draft = HostDraft(host: host)
        #expect(draft.rexWSSURL == endpoint.url.absoluteString)
        draft.rexWSSURL = "wss://other.tail1234.ts.net:8443"
        let edited = try #require(draft.makeHost(id: host.id))
        #expect(edited.id == host.id)
        #expect(edited.name == "Mac")
        #expect(edited.rexWSS?.effectivePort == 8443)
    }

    @Test func anSSHDraftStillNeedsItsUsernameAndRoute() {
        var draft = HostDraft()
        draft.rexWSSURL = "https://mac.tail1234.ts.net"
        #expect(!draft.isValid)
        #expect(draft.rexWSSEndpoint == nil)
    }

    @Test func aWSSHostRunsOnlyTheConnectionCheck() {
        let wss = Host.rexWSS(endpoint: endpoint)
        #expect(PreflightCheck.cases(for: wss) == [.connection])
        #expect(PreflightCheck.connection.title(for: wss) != PreflightCheck.connection.title(for: wss.serverKind))
        let ssh = Host(address: "box.example", username: "dev", serverKind: .rex)
        #expect(PreflightCheck.cases(for: ssh) == PreflightCheck.cases(for: ServerKind.rex))
    }

    @Test func aWSSHostHasNoHostHelperOrIntegrations() {
        let wss = Host.rexWSS(endpoint: endpoint)
        #expect(!wss.usesHostHelper)
        #expect(!wss.hasHostIntegrations)
        let ssh = Host(address: "box.example", username: "dev", serverKind: .rex)
        #expect(ssh.usesHostHelper)
        #expect(ssh.hasHostIntegrations)
    }

    @Test func aWSSHostOffersNoFilesChatUploadsOrProjects() {
        let wss = Host.rexWSS(endpoint: endpoint).capabilities
        #expect(!wss.usesSSH)
        #expect(!wss.chat && !wss.uploads && !wss.readsProjects && !wss.createsWorktrees)
        #expect(!wss.offersFiles(directory: "/Users/dev"))
        #expect(wss.startsTerminals)
        let ssh = HostCapabilities(serverKind: .rex, coreKernel: HerdrCoreLocator.macOSKernel)
        #expect(ssh.usesSSH && ssh.chat && ssh.uploads && ssh.offersFiles(directory: "/Users/dev"))
    }

    @Test func aWSSHostWithAKnownKernelStillOffersNoSSHFeatures() {
        let wss = HostCapabilities(
            serverKind: .rex, coreKernel: HerdrCoreLocator.macOSKernel, usesSSH: false)
        #expect(!wss.chat && !wss.uploads && !wss.readsProjects && !wss.offersFiles(directory: "/Users/dev"))
        #expect(wss.startsTerminals)
    }

    @Test func aWSSMachineUsesNoSSH() {
        let machine = HostMachine.grouped([Host.rexWSS(endpoint: endpoint)])
        #expect(machine.allSatisfy { !$0.usesSSH })
    }
}
