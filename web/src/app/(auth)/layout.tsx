"use client";

import type { ReactNode } from "react";
import { I18nProvider } from "@/i18n/provider";

export default function AuthLayout({ children }: { readonly children: ReactNode }) {
  return <I18nProvider>{children}</I18nProvider>;
}
