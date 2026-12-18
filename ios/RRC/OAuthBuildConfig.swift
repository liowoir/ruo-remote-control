import Foundation

/// App-owned OAuth settings are added to the unsigned IPA on the user's PC, before sideload signing.
/// The cloud build never receives the existing desktop configuration or the user's account credentials.
enum GoogleConfig {
    static var clientId: String { Bundle.main.object(forInfoDictionaryKey: "RRCGoogleClientID") as? String ?? "" }
    static var clientSecret: String { Bundle.main.object(forInfoDictionaryKey: "RRCGoogleClientSecret") as? String ?? "" }
}
