import { useEffect, useState } from "react";
import Landing from "./landing/Landing";
import { Dashboard } from "./investigation/Dashboard";
import { useWorkspace } from "./investigation/useWorkspace";
import "./App.css";

export default function App() {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const change = () => setHash(location.hash);
    window.addEventListener("hashchange", change);
    return () => window.removeEventListener("hashchange", change);
  }, []);
  useEffect(() => {
    if (!hash.startsWith("#/")) {
      if (hash) document.getElementById(hash.slice(1))?.scrollIntoView();
      else window.scrollTo(0, 0);
    }
  }, [hash]);
  const routed = hash.startsWith("#/"),
    route = hash.slice(2).split("/");
  // Owned here, above the landing/workspace switch, for the lifetime of the document: a command
  // sent before visiting the landing page still reconciles its incident on return.
  const workspace = useWorkspace(routed && route[0] === "incident" ? route[1] : undefined, routed);
  return routed ? <Dashboard route={route} workspace={workspace} /> : <Landing />;
}
