import { ArrowRight, SquareDashed } from "lucide-react";
import replay from "./recording.json";
import "./landing.css";

const launch = (
  <a className="cta" href="#/incidents">
    Launch workspace <ArrowRight size={17} />
  </a>
);
const steps = [
  ["Ingest", "Logs become one event schema. Same input and seed, same output."],
  ["Detect", "Rules and a timing statistic flag what stands out."],
  [
    "Correlate",
    "Detections that share a user, host or IP can form one incident.",
  ],
  ["Weigh", "Attack and innocent explanations are scored side by side."],
  ["Decide", "A named person approves or rejects each proposal."],
  ["Act", "Approved actions run against the simulator only."],
  ["Verify", "Simulated time advances and Argos checks the evidence again."],
];
function Recording() {
  return (
    <aside className="record">
      <header>
        <strong>An investigation, start to finish · seed 7</strong>
        <code className="recorded">Prerecorded simulation · not live</code>
      </header>
      <ol>
        <li>
          <small>Events</small>14 failed logins for <code>admin</code>, then a
          success, from <code>185.220.101.45</code>
        </li>
        <li>
          <small>Detections</small>3 detections, including periodic beaconing to{" "}
          <code>91.234.33.20:4444</code>
        </li>
        <li>
          <small>Competing explanations</small>
          {replay.scores.map((x) => (
            <div key={x.title} className="rating">
              <span>{x.title}</span>
              <b>{x.score.toFixed(2)}</b>
              <div>
                <i style={{ width: x.score * 100 + "%" }} />
              </div>
            </div>
          ))}
        </li>
        <li>
          <small>First decision</small>Analyst approves{" "}
          <code>block_ip 185.220.101.45</code> <em>simulated</em>
        </li>
        <li>
          <small>Verification</small>Traffic to 91.234.33.20 continues. Argos
          reopens the case. <em>failed</em>
        </li>
        <li>
          <small>Resolution</small>After a second approval, {replay.refused}{" "}
          attempts are refused. <em>verified</em>
        </li>
      </ol>
    </aside>
  );
}
export default function Landing() {
  return (
    <main className="paper">
      <nav className="sheet">
        <a className="brand" href="#">
          <span className="mark" />
          Argos
        </a>
        <a href="#how">How it works</a>
        <a href="#evidence">Evidence</a>
        <a href="#about">About the demo</a>
        <a href="#/logs">Analyze logs</a>
        {launch}
      </nav>
      <section className="sheet hero">
        <div>
          <h1>
            Every conclusion,
            <br />
            traced to its evidence.
          </h1>
          <p>
            Argos weighs security alerts against innocent explanations, shows
            you the events behind each conclusion, and acts only when you
            approve. Then it checks that the fix actually worked.
          </p>
          <div className="hero-buttons">
            {launch}
            <a href="#/logs">Analyze your own logs</a>
          </div>
          <span className="note">
            <SquareDashed size={16} /> Runs on a built-in attack simulator.
            Responses never touch real systems.
          </span>
        </div>
        <Recording />
      </section>
      <section id="evidence">
        <div className="sheet">
          <h2>The evidence is the interface.</h2>
          <p>
            Each entity gets a lifeline, each event a mark in time, each
            detection a bracket over the events it cites. In the workspace,
            select a mark to inspect the original log line.
          </p>
          <a href="#/incidents" className="preview">
            <img
              alt="Open workspace. Prerecorded seed 7 investigation showing event connections and competing hypotheses"
              src="/ledger.png"
              width="1440"
              height="900"
            />
          </a>
          <div className="columns">
            {[
              [
                "Competing hypotheses",
                "Compare the attack with innocent explanations, check by check, with the events each check examined.",
              ],
              [
                "Decisions stay human",
                "Proposed actions wait for a named approver. Approval runs them in the simulator and writes to the audit trail.",
              ],
              [
                "Verification, not assumption",
                "After a response, Argos advances simulated time and checks again. If the threat persists, the incident reopens.",
              ],
            ].map(([title, text]) => (
              <div key={title}>
                <b>{title}</b>
                {text}
              </div>
            ))}
          </div>
        </div>
      </section>
      <section className="sheet section" id="how">
        <h2>A loop that can say it was wrong.</h2>
        <p>
          The investigation uses deterministic rules. Each decision leaves an
          audit record.
        </p>
        <div className="columns loop">
          {steps.map(([title, text]) => (
            <div key={title}>
              <b>{title}</b>
              {text}
            </div>
          ))}
        </div>
        <div className="backtrack">↰ Reopens if verification fails</div>
      </section>
      <section className="sheet section rules">
        <div>
          <h2>Rules decide. Language models don’t.</h2>
          <p>
            Verdicts, scores and actions come from rules that cite event IDs. An
            optional language model can write a labelled summary. It cannot
            change the verdict.
          </p>
          <p>
            Scores are weighted shares of checks passed. They don’t measure
            probability or detection accuracy.
          </p>
        </div>
        <div>
          <small>Credential compromise · checks</small>
          {replay.checks.map((c) => (
            <div key={c.detail} className="proof">
              <span>{c.detail}</span>
              <span>{c.passed ? "✓ passed" : "× unmet"}</span>
              <code>
                {c.ids[0]} {c.ids.length > 1 && "+" + (c.ids.length - 1)}
              </code>
            </div>
          ))}
          <div className="progress">
            {replay.progress.map((p, i) => (
              <div key={p.time}>
                <b>{p.score}</b>
                {p.time} ·{" "}
                {["login detected", "first destination", "beacon detected"][i]}
              </div>
            ))}
          </div>
          <code>Prerecorded simulation · brute_force_c2 · seed 7</code>
        </div>
      </section>
      <section className="sheet section" id="about">
        <h3>About this demo</h3>
        <div className="columns">
          {[
            [
              "Simulated environment",
              "A seeded simulator generates events. Actions affect only that simulation.",
            ],
            [
              "Accuracy not yet measured",
              "The scenarios are development examples. Independent accuracy is unknown.",
            ],
            [
              "Single run, in memory",
              "One simulation per server process. Starting a new one replaces it for everyone.",
            ],
            [
              "Self-declared approvers",
              "Approver names are recorded but not authenticated.",
            ],
          ].map(([title, text]) => (
            <div key={title}>
              <b>{title}</b>
              {text}
            </div>
          ))}
        </div>
      </section>
      <footer className="sheet section">
        <h2>See it investigate, in a couple of minutes.</h2>
        {launch}
      </footer>
    </main>
  );
}
