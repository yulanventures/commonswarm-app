import { installMobileCryptoPolyfill } from "./src/lib/install-crypto-polyfill.ts";
installMobileCryptoPolyfill();

import "react-native-gesture-handler";
import "./global.css";
import { registerRootComponent } from "expo";
import { enableScreens } from "react-native-screens";
import { MobileApp } from "./src/App.tsx";

enableScreens(true);
registerRootComponent(MobileApp);
