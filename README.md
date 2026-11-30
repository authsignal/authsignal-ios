<img width="1070" alt="Authsignal" src="https://raw.githubusercontent.com/authsignal/authsignal-ios/main/.github/images/authsignal.png">

# Authsignal iOS

Check out our [official iOS documentation](https://docs.authsignal.com/sdks/client/ios).

## Installation

#### Swift Package Manager

Add authsignal-ios to the dependencies value of your Package.swift.

```swift
dependencies: [
    .package(url: "https://github.com/authsignal/authsignal-ios.git", from: "2.14.1")
]
```

Or in Xcode, go to File > Add Package Dependencies and enter `https://github.com/authsignal/authsignal-ios.git`.

#### CocoaPods

CocoaPods trunk is read-only from December 2, 2026, so 2.14.1 is the last version published there. To get newer versions with CocoaPods, install the pod from this repository, replacing the tag with the [latest release](https://github.com/authsignal/authsignal-ios/releases):

```rb
pod 'Authsignal', :git => 'https://github.com/authsignal/authsignal-ios.git', :tag => 'v2.14.1'
```

## Initialization

```swift
import Authsignal
...

let authsignal = Authsignal(clientID: "YOUR_TENANT_ID", baseURL: "YOUR_REGION_BASE_URL")
```

You can find your client or tenant ID in the [Authsignal Portal](https://portal.authsignal.com/organisations/tenants/api).

You must specify the correct base URL for your tenant's region.

| Region      | Base URL                         |
| ----------- | -------------------------------- |
| US (Oregon) | https://api.authsignal.com/v1    |
| AU (Sydney) | https://au.api.authsignal.com/v1 |
| EU (Dublin) | https://eu.api.authsignal.com/v1 |

## Usage

### Passkeys

For more detailed info on how add passkeys to your app using Authsignal, check out our [official passkey documentation for iOS](https://docs.authsignal.com/sdks/client/ios#passkeys).

### Push auth

To see how to add push authentication to your app using Authsignal, see our [official push documentation for iOS](https://docs.authsignal.com/sdks/client/ios#push).
