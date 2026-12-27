#include "stdafx.h"
#include "SecurityAttribute.h"
#include <Sddl.h>
#include <string>
#include <vector>
#ifndef SDDL_ALL_APP_PACKAGES
#define SDDL_ALL_APP_PACKAGES TEXT("AC")
#endif
namespace weasel {
void SecurityAttribute::_Init() {
  // Hardened DACL: SYSTEM full, current user full, ALL APPLICATION PACKAGES
  // read/write only. Everyone (WD) removed; handles not inheritable.
  LPWSTR user_sid_str = NULL;
  HANDLE token = NULL;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, NULL, 0, &needed);
    std::vector<BYTE> buf(needed);
    if (GetTokenInformation(token, TokenUser, buf.data(), needed, &needed)) {
      ConvertSidToStringSidW(
          reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid, &user_sid_str);
    }
    CloseHandle(token);
  }
  std::wstring sddl;
  if (user_sid_str) {
    sddl = std::wstring(L"S:(ML;;NW;;;LW)D:(A;;FA;;;SY)(A;;FA;;;") +
           user_sid_str + L")(A;;FRFW;;;AC)";
    LocalFree(user_sid_str);
  } else {
    sddl = L"S:(ML;;NW;;;LW)D:(A;;FA;;;SY)(A;;FRFW;;;AC)";
  }
  ConvertStringSecurityDescriptorToSecurityDescriptor(
      sddl.c_str(), SDDL_REVISION_1, &pd, NULL);
  sa.nLength = sizeof(SECURITY_ATTRIBUTES);
  sa.lpSecurityDescriptor = pd;
  sa.bInheritHandle = FALSE;
}
SECURITY_ATTRIBUTES* SecurityAttribute::get_attr() {
  return &sa;
}
};  // namespace weasel
