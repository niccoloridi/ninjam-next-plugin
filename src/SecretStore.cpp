#include "SecretStore.h"

#if JUCE_MAC
  #include <Security/Security.h>
  #include <CoreFoundation/CoreFoundation.h>
#elif JUCE_WINDOWS
  #include <windows.h>
  #include <wincred.h>
#endif

namespace ninjam::security
{
  static constexpr const char* kServiceName = "NinjamNext";

  juce::String makeAccountKey(const juce::String& host, const juce::String& user)
  {
    if (host.isEmpty() || user.isEmpty())
      return {};
    return host + "::" + user;
  }

#if JUCE_MAC

  static CFStringRef toCFString(const juce::String& s)
  {
    return CFStringCreateWithCString(kCFAllocatorDefault, s.toRawUTF8(), kCFStringEncodingUTF8);
  }

  static bool findExisting(const juce::String& accountKey)
  {
    CFStringRef service = toCFString(kServiceName);
    CFStringRef account = toCFString(accountKey);
    const void* keys[] = { kSecClass, kSecAttrService, kSecAttrAccount };
    const void* vals[] = { kSecClassGenericPassword, service, account };
    CFDictionaryRef query = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 3,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
    OSStatus status = SecItemCopyMatching(query, nullptr);
    CFRelease(query);
    CFRelease(service);
    CFRelease(account);
    return status == errSecSuccess;
  }

  bool savePassword(const juce::String& accountKey, const juce::String& password)
  {
    if (accountKey.isEmpty())
      return false;

    if (password.isEmpty())
      return erasePassword(accountKey);

    CFStringRef service = toCFString(kServiceName);
    CFStringRef account = toCFString(accountKey);
    const auto pwUtf8 = password.toRawUTF8();
    CFDataRef pwData = CFDataCreate(kCFAllocatorDefault,
                                    reinterpret_cast<const UInt8*>(pwUtf8),
                                    static_cast<CFIndex>(std::strlen(pwUtf8)));

    OSStatus status;
    if (findExisting(accountKey))
    {
      const void* qKeys[] = { kSecClass, kSecAttrService, kSecAttrAccount };
      const void* qVals[] = { kSecClassGenericPassword, service, account };
      CFDictionaryRef query = CFDictionaryCreate(kCFAllocatorDefault, qKeys, qVals, 3,
                                                 &kCFTypeDictionaryKeyCallBacks,
                                                 &kCFTypeDictionaryValueCallBacks);
      const void* uKeys[] = { kSecValueData };
      const void* uVals[] = { pwData };
      CFDictionaryRef update = CFDictionaryCreate(kCFAllocatorDefault, uKeys, uVals, 1,
                                                  &kCFTypeDictionaryKeyCallBacks,
                                                  &kCFTypeDictionaryValueCallBacks);
      status = SecItemUpdate(query, update);
      CFRelease(query);
      CFRelease(update);
    }
    else
    {
      const void* keys[] = { kSecClass, kSecAttrService, kSecAttrAccount, kSecValueData };
      const void* vals[] = { kSecClassGenericPassword, service, account, pwData };
      CFDictionaryRef attrs = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 4,
                                                 &kCFTypeDictionaryKeyCallBacks,
                                                 &kCFTypeDictionaryValueCallBacks);
      status = SecItemAdd(attrs, nullptr);
      CFRelease(attrs);
    }

    CFRelease(pwData);
    CFRelease(service);
    CFRelease(account);
    return status == errSecSuccess;
  }

  juce::String loadPassword(const juce::String& accountKey)
  {
    if (accountKey.isEmpty())
      return {};

    CFStringRef service = toCFString(kServiceName);
    CFStringRef account = toCFString(accountKey);
    const void* keys[] = { kSecClass, kSecAttrService, kSecAttrAccount, kSecReturnData, kSecMatchLimit };
    const void* vals[] = { kSecClassGenericPassword, service, account, kCFBooleanTrue, kSecMatchLimitOne };
    CFDictionaryRef query = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 5,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);

    CFTypeRef result = nullptr;
    OSStatus status = SecItemCopyMatching(query, &result);
    CFRelease(query);
    CFRelease(service);
    CFRelease(account);

    if (status != errSecSuccess || result == nullptr)
      return {};

    juce::String out;
    if (CFGetTypeID(result) == CFDataGetTypeID())
    {
      auto data = static_cast<CFDataRef>(result);
      const auto len = CFDataGetLength(data);
      const auto bytes = CFDataGetBytePtr(data);
      out = juce::String::fromUTF8(reinterpret_cast<const char*>(bytes), static_cast<int>(len));
    }
    CFRelease(result);
    return out;
  }

  bool erasePassword(const juce::String& accountKey)
  {
    if (accountKey.isEmpty())
      return false;

    CFStringRef service = toCFString(kServiceName);
    CFStringRef account = toCFString(accountKey);
    const void* keys[] = { kSecClass, kSecAttrService, kSecAttrAccount };
    const void* vals[] = { kSecClassGenericPassword, service, account };
    CFDictionaryRef query = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 3,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
    OSStatus status = SecItemDelete(query);
    CFRelease(query);
    CFRelease(service);
    CFRelease(account);
    return status == errSecSuccess;
  }

#elif JUCE_WINDOWS

  static std::wstring targetName(const juce::String& accountKey)
  {
    const juce::String full = juce::String(kServiceName) + "::" + accountKey;
    return full.toWideCharPointer();
  }

  bool savePassword(const juce::String& accountKey, const juce::String& password)
  {
    if (accountKey.isEmpty())
      return false;

    if (password.isEmpty())
      return erasePassword(accountKey);

    const auto target = targetName(accountKey);
    const auto pwUtf8 = password.toRawUTF8();
    const DWORD pwLen = static_cast<DWORD>(std::strlen(pwUtf8));

    CREDENTIALW cred = {};
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = const_cast<LPWSTR>(target.c_str());
    cred.CredentialBlobSize = pwLen;
    cred.CredentialBlob = reinterpret_cast<LPBYTE>(const_cast<char*>(pwUtf8));
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;

    return CredWriteW(&cred, 0) == TRUE;
  }

  juce::String loadPassword(const juce::String& accountKey)
  {
    if (accountKey.isEmpty())
      return {};

    const auto target = targetName(accountKey);
    PCREDENTIALW cred = nullptr;
    if (!CredReadW(target.c_str(), CRED_TYPE_GENERIC, 0, &cred) || cred == nullptr)
      return {};

    juce::String out = juce::String::fromUTF8(reinterpret_cast<const char*>(cred->CredentialBlob),
                                              static_cast<int>(cred->CredentialBlobSize));
    CredFree(cred);
    return out;
  }

  bool erasePassword(const juce::String& accountKey)
  {
    if (accountKey.isEmpty())
      return false;
    const auto target = targetName(accountKey);
    return CredDeleteW(target.c_str(), CRED_TYPE_GENERIC, 0) == TRUE;
  }

#else

  bool savePassword(const juce::String&, const juce::String&) { return false; }
  juce::String loadPassword(const juce::String&) { return {}; }
  bool erasePassword(const juce::String&) { return false; }

#endif
}
