#pragma once

// Google OAuth "Desktop app" client (created in the Google Cloud console: Google Auth Platform -> Clients).
// The client id/secret are NOT in the repository. Put them in win/google_config.local.h (git-ignored):
//
//     #define RRC_GOOGLE_CLIENT_ID     "....apps.googleusercontent.com"
//     #define RRC_GOOGLE_CLIENT_SECRET "GOCSPX-...."
//
// They are compiled into the RRC.exe you build. (For an installed desktop app Google treats the secret as
// non-confidential and relies on PKCE, but it still doesn't belong in source control.)
// At run time the environment variables RRC_GOOGLE_CLIENT_ID / RRC_GOOGLE_CLIENT_SECRET override them.
// Without either, Google sign-in is simply unavailable and RRC says so.
#if __has_include("google_config.local.h")
#include "google_config.local.h"
#endif

namespace flux::gauth {

#ifdef RRC_GOOGLE_CLIENT_ID
inline constexpr const char* kClientId = RRC_GOOGLE_CLIENT_ID;
#else
inline constexpr const char* kClientId = "";
#endif
#ifdef RRC_GOOGLE_CLIENT_SECRET
inline constexpr const char* kClientSecret = RRC_GOOGLE_CLIENT_SECRET;
#else
inline constexpr const char* kClientSecret = "";
#endif

}  // namespace flux::gauth
