import Foundation
import Flutter

#if canImport(FamilyControls)
import FamilyControls
#endif
#if canImport(ManagedSettings)
import ManagedSettings
#endif

/// RiskGuard iOS Screen Time & ManagedSettings Bridge (Risk Technologies).
///
/// Requires Apple Developer entitlement `com.apple.developer.family-controls`
/// and App Group `group.com.risktechnologies.riskguard` configured in Xcode.
@objc final class RiskGuardScreenTimeBridge: NSObject {
    private static let channelName = "com.risktechnologies.riskguard/protection"
    private static let policyKey = "riskguard_ios_policy_snapshot"
    private static let lockKey = "riskguard_ios_uninstall_locked"

    static func register(with messenger: FlutterBinaryMessenger) {
        let channel = FlutterMethodChannel(name: channelName, binaryMessenger: messenger)
        channel.setMethodCallHandler { call, result in
            switch call.method {
            case "getStatus":
                result([
                    "vpnActive": false,
                    "accessibilityEnabled": false,
                    "usageStatsEnabled": false,
                    "deviceAdminEnabled": UserDefaults.standard.bool(forKey: lockKey),
                    "iosFamilyControlsAuthorized": isFamilyControlsAuthorized()
                ])
            case "requestDeviceAdminLock":
                requestFamilyControlsAuthorization { authorized in
                    if authorized {
                        applyUninstallShield(locked: true)
                    }
                    result(authorized)
                }
            case "setUninstallLockState":
                let args = call.arguments as? [String: Any]
                let locked = args?["locked"] as? Bool ?? true
                UserDefaults.standard.set(locked, forKey: lockKey)
                applyUninstallShield(locked: locked)
                result(true)
            case "syncPolicySnapshot":
                if let args = call.arguments as? [String: Any],
                   let json = args["policyJson"] as? String {
                    UserDefaults.standard.set(json, forKey: policyKey)
                    applyWebContentFilter(policyJson: json)
                }
                result(true)
            default:
                result(FlutterMethodNotImplemented)
            }
        }
    }

    private static func isFamilyControlsAuthorized() -> Bool {
        #if canImport(FamilyControls)
        if #available(iOS 16.0, *) {
            return AuthorizationCenter.shared.authorizationStatus == .approved
        }
        #endif
        return false
    }

    private static func requestFamilyControlsAuthorization(completion: @escaping (Bool) -> Void) {
        #if canImport(FamilyControls)
        if #available(iOS 16.0, *) {
            Task {
                do {
                    try await AuthorizationCenter.shared.requestAuthorization(for: .individual)
                    DispatchQueue.main.async { completion(true) }
                } catch {
                    DispatchQueue.main.async { completion(false) }
                }
            }
            return
        }
        #endif
        completion(false)
    }

    private static func applyUninstallShield(locked: Bool) {
        #if canImport(ManagedSettings)
        if #available(iOS 16.0, *) {
            let store = ManagedSettingsStore()
            store.application.denyAppRemoval = locked
        }
        #endif
    }

    private static func applyWebContentFilter(policyJson: String) {
        #if canImport(ManagedSettings)
        if #available(iOS 16.0, *) {
            guard let data = policyJson.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                return
            }
            let store = ManagedSettingsStore()
            let cfg = obj["config"] as? [String: Any]
            let adultEnabled = cfg?["adult_shield_enabled"] as? Bool ?? true
            var blockedDomains = Set<WebDomain>()
            if let siteRules = obj["site_rules"] as? [[String: Any]] {
                for rule in siteRules {
                    let enabled = rule["enabled"] as? Bool ?? true
                    let listType = rule["list_type"] as? String ?? "block"
                    if enabled && listType == "block", let pat = rule["pattern"] as? String {
                        blockedDomains.insert(WebDomain(domain: pat.replacingOccurrences(of: "*.", with: "")))
                    }
                }
            }
            if adultEnabled {
                store.webContent.blockedByFilter = .auto(blockedDomains, except: [])
            } else {
                store.webContent.blockedByFilter = blockedDomains.isEmpty ? nil : .specific(blockedDomains)
            }
        }
        #endif
    }
}
