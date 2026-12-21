import { useEffect, useState } from "react";
import Landing from "./landing/Landing";
import { Dashboard } from "./investigation/Dashboard";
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
  return hash.startsWith("#/") ? <Dashboard route={hash.slice(2).split("/")} /> : <Landing />;
}
