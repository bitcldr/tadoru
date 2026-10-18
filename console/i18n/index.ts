import i18n from "i18next"
import { initReactI18next } from "react-i18next"

import en from "./locales/en/common.json"

// English only for now. Every string still goes through i18next, so a second language is a file.
void i18n.use(initReactI18next).init({
  lng: "en",
  fallbackLng: "en",
  resources: { en: { common: en } },
  defaultNS: "common",
  interpolation: { escapeValue: false },
})

export default i18n
