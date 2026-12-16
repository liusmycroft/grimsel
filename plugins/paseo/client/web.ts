import { Linking, Platform } from "react-native";
import { isValidHttpUrl } from "../shared/identity";

// This plugin typechecks without the DOM library. Declare only what this module uses.
declare const window: { open(url: string, target: string, features: string): unknown };

export async function openExternal(url: string): Promise<void> {
  const trimmed = url.trim();
  if (!isValidHttpUrl(trimmed)) {
    throw new Error("Only http:// and https:// URLs can be opened.");
  }
  if (Platform.OS === "web") {
    window.open(trimmed, "_blank", "noopener,noreferrer");
    return;
  }
  await Linking.openURL(trimmed);
}
