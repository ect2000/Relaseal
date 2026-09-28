import { ImageResponse } from "next/og";
export const alt = "Relaseal — CRA evidence. Generated from every release.";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";
export default function Image() {
  return new ImageResponse(
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        background: "#0b1017",
        color: "#ecf3ff",
        width: "100%",
        height: "100%",
        padding: 70,
        fontFamily: "sans-serif",
      }}
    >
      <div style={{ fontSize: 35, display: "flex", color: "#bed4f2" }}>
        Relaseal.
      </div>
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          fontSize: 74,
          letterSpacing: -3,
          marginTop: 80,
          lineHeight: 1.1,
        }}
      >
        <span>CRA evidence.</span>
        <span style={{ color: "#9daec5" }}>Generated from every release.</span>
      </div>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          marginTop: 65,
          fontSize: 21,
          color: "#91a3bd",
        }}
      >
        <span>Evidence for every release.</span>
        <span>Explore the Release Passport →</span>
      </div>
    </div>,
    size,
  );
}
