import type { ReactNode } from "react";
import "./globals.css";

export const metadata = {
  title: "Control Relay",
  description:
    "Store-and-forward relay for Control Launcher chat and walkie-talkie. Identity is a keypair; payloads are ciphertext.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
