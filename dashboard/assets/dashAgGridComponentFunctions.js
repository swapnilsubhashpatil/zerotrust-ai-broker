// Table cell renderers for the SOC dashboard (dashboard/app.py). Plain React elements with text children, so
// values from the audit log are always shown as text, never as HTML.
var dagcomponentfuncs = (window.dashAgGridComponentFunctions = window.dashAgGridComponentFunctions || {});

// A decision as a pill in plain words (the broker's own term on hover): "Allowed" green, "Flagged" amber,
// "Sent to a human" grey, "Blocked" rust.
dagcomponentfuncs.DecisionBadge = function (props) {
  var words = { ALLOW: "Allowed", MONITOR: "Flagged", STEP_UP: "Sent to a human", BLOCK: "Blocked" };
  // [background, text], from the page's three hues (dashboard/views.py): green, amber, rust; grey for STEP_UP
  var colours = {
    ALLOW: ["rgba(63, 158, 134, 0.16)", "#6fc2aa"],
    MONITOR: ["rgba(224, 164, 58, 0.16)", "#ecc27a"],
    STEP_UP: ["rgba(139, 145, 157, 0.16)", "#b1b5bf"],
    BLOCK: ["rgba(224, 106, 78, 0.18)", "#f0957f"],
  };
  var pair = colours[props.value] || colours.STEP_UP;
  return React.createElement(
    "span",
    {
      title: "Broker decision: " + String(props.value),
      style: {
        background: pair[0], color: pair[1], padding: "2px 10px", borderRadius: "999px",
        fontSize: "12px", fontWeight: 600, letterSpacing: "0.01em",
      },
    },
    words[props.value] || String(props.value)
  );
};

// A 0-100 risk score as a thin bar with the number: green below 20, amber from 20, rust from 75 (the policy bands).
dagcomponentfuncs.RiskBar = function (props) {
  if (props.value === null || props.value === undefined) {
    return React.createElement("span", { style: { color: "#666d7a" } }, "-");
  }
  var v = Math.max(0, Math.min(100, Number(props.value)));
  var colour = v >= 75 ? "#e06a4e" : v >= 20 ? "#e0a43a" : "#3f9e86"; // the policy bands: low, review, block
  return React.createElement(
    "div",
    { style: { display: "flex", alignItems: "center", gap: "8px", height: "100%" } },
    React.createElement(
      "div",
      { style: { flex: 1, height: "6px", borderRadius: "999px", background: "#2c3039", overflow: "hidden" } },
      React.createElement("div", { style: { width: v + "%", height: "100%", background: colour } })
    ),
    React.createElement("span", { style: { minWidth: "28px", textAlign: "right", fontVariantNumeric: "tabular-nums" } },
      Math.round(v))
  );
};
