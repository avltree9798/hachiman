/** Human text for an APNs push result from the console ("sent" or "failed:<APNs reason>"). */
export function pushResultText(result: string | null | undefined): string {
  if (!result) return "No scan requested yet.";
  if (result === "sent") return "Apple accepted the request. iOS decides when to wake the app, usually within a minute; it may hold it if the phone is in Low Power Mode or the app was force-quit.";
  const reason = result.replace(/^failed:/, "");
  const known: Record<string, string> = {
    BadDeviceToken: "Apple rejected the phone's push token. It registers a new one the next time the app runs.",
    Unregistered: "The app is no longer registered for pushes on this phone (reinstalled or removed). Open the app once.",
    DeviceTokenNotForTopic: "The token belongs to a different app ID. Check APNS_TOPIC matches the app's bundle ID.",
    InvalidProviderToken: "Apple rejected the console's key. Check APNS_AUTH_KEY, APNS_KEY_ID and APNS_TEAM_ID.",
    TooManyRequests: "Apple is throttling pushes to this phone. Try again later.",
  };
  if (reason.startsWith("transport:")) return "The console couldn't reach Apple's push service.";
  return known[reason] ?? `Apple refused the push (${reason}).`;
}
