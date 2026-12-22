import { useEffect, useState } from "react";
export const clock = (s: string) => s.slice(11, 19);
export const human = (s: string) => s.replaceAll("_", " ");
export const sentence = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
export const jump = (id: string, tab = "investigation") => "#/incident/" + id + "/" + tab;
export function useMobile() {
  const [small, set] = useState(() => matchMedia("(max-width:760px)").matches);
  useEffect(() => {
    const mq = matchMedia("(max-width:760px)");
    const update = () => set(mq.matches);
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);
  return small;
}
