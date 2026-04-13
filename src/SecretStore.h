#pragma once

#include <JuceHeader.h>

namespace ninjam::security
{
  // Build the account key from a host/user pair. Empty inputs yield an empty key.
  juce::String makeAccountKey(const juce::String& host, const juce::String& user);

  // Store a password in the OS keychain under the given account key. Returns
  // true on success. An empty password erases any existing entry.
  bool savePassword(const juce::String& accountKey, const juce::String& password);

  // Read a password from the OS keychain. Returns an empty string if not found
  // or if access is denied.
  juce::String loadPassword(const juce::String& accountKey);

  // Remove a password entry. Returns true if an entry existed and was removed.
  bool erasePassword(const juce::String& accountKey);
}
