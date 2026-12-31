import * as __orig from "./index.mjs";
import { wrapPluginModule } from "./wrap-chrome-oauth.mjs";
const __wrapped = wrapPluginModule(__orig, { namespace: "phanthycode" });
export const PhanthyCodeAuthPlugin = __wrapped["PhanthyCodeAuthPlugin"];
export const _internal = __wrapped["_internal"];
