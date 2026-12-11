import "./src/lib/bootstrap-hermes-polyfills.ts";
import "react-native-gesture-handler";
import "./global.css";
import { registerRootComponent } from "expo";
import { enableScreens } from "react-native-screens";
import { MobileApp } from "./src/App.tsx";

enableScreens(true);
registerRootComponent(MobileApp);
