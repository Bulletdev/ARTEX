import i18n from "i18next";
import { initReactI18next } from "react-i18next";

import enCommon from "./locales/en/common.json";
import enAuth from "./locales/en/auth.json";
import enSidebar from "./locales/en/sidebar.json";
import enDashboard from "./locales/en/dashboard.json";
import enTasks from "./locales/en/tasks.json";
import enFindings from "./locales/en/findings.json";
import enAssets from "./locales/en/assets.json";
import enTraffic from "./locales/en/traffic.json";
import enWorkspace from "./locales/en/workspace.json";
import enChat from "./locales/en/chat.json";
import enSystem from "./locales/en/system.json";
import enAgents from "./locales/en/agents.json";
import enLlm from "./locales/en/llm.json";
import enMcp from "./locales/en/mcp.json";
import enTools from "./locales/en/tools.json";
import enSkills from "./locales/en/skills.json";
import enSettings from "./locales/en/settings.json";
import enIntercept from "./locales/en/intercept.json";
import enNotify from "./locales/en/notify.json";
import enCommands from "./locales/en/commands.json";

import zhCommon from "./locales/zh/common.json";
import zhAuth from "./locales/zh/auth.json";
import zhSidebar from "./locales/zh/sidebar.json";
import zhDashboard from "./locales/zh/dashboard.json";
import zhTasks from "./locales/zh/tasks.json";
import zhFindings from "./locales/zh/findings.json";
import zhAssets from "./locales/zh/assets.json";
import zhTraffic from "./locales/zh/traffic.json";
import zhWorkspace from "./locales/zh/workspace.json";
import zhChat from "./locales/zh/chat.json";
import zhSystem from "./locales/zh/system.json";
import zhAgents from "./locales/zh/agents.json";
import zhLlm from "./locales/zh/llm.json";
import zhMcp from "./locales/zh/mcp.json";
import zhTools from "./locales/zh/tools.json";
import zhSkills from "./locales/zh/skills.json";
import zhSettings from "./locales/zh/settings.json";
import zhIntercept from "./locales/zh/intercept.json";
import zhNotify from "./locales/zh/notify.json";
import zhCommands from "./locales/zh/commands.json";

const savedLang = (() => {
  if (typeof window === "undefined") return null;
  const migrated = localStorage.getItem("artex-i18n-v2");
  if (!migrated) {
    localStorage.setItem("artex-lang", "en");
    localStorage.setItem("artex-i18n-v2", "1");
    return "en";
  }
  return localStorage.getItem("artex-lang") || "en";
})();

i18n.use(initReactI18next).init({
  resources: {
    en: {
      common: enCommon,
      auth: enAuth,
      sidebar: enSidebar,
      dashboard: enDashboard,
      tasks: enTasks,
      findings: enFindings,
      assets: enAssets,
      traffic: enTraffic,
      workspace: enWorkspace,
      chat: enChat,
      system: enSystem,
      agents: enAgents,
      llm: enLlm,
      mcp: enMcp,
      tools: enTools,
      skills: enSkills,
      settings: enSettings,
      intercept: enIntercept,
      notify: enNotify,
      commands: enCommands,
    },
    zh: {
      common: zhCommon,
      auth: zhAuth,
      sidebar: zhSidebar,
      dashboard: zhDashboard,
      tasks: zhTasks,
      findings: zhFindings,
      assets: zhAssets,
      traffic: zhTraffic,
      workspace: zhWorkspace,
      chat: zhChat,
      system: zhSystem,
      agents: zhAgents,
      llm: zhLlm,
      mcp: zhMcp,
      tools: zhTools,
      skills: zhSkills,
      settings: zhSettings,
      intercept: zhIntercept,
      notify: zhNotify,
      commands: zhCommands,
    },
  },
  lng: savedLang || "en",
  fallbackLng: "en",
  defaultNS: "common",
  interpolation: {
    escapeValue: false,
  },
});

export default i18n;
