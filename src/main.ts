import { initUI } from "./ui/controller.ts";
import { mountFteChallenge } from "./student-challenge.ts";

const app = document.getElementById("app");
if (app) initUI(app);

/** The exhibit strip underlines the exhibit a reader last jumped to. */
const stripLinks = [...document.querySelectorAll<HTMLAnchorElement>(".exhibit-strip a.exhibit-strip-item")];
const markCurrentExhibit = (): void => {
  for (const link of stripLinks) {
    if (link.hash === location.hash) link.setAttribute("aria-current", "true");
    else link.removeAttribute("aria-current");
  }
};
markCurrentExhibit();
window.addEventListener("hashchange", markCurrentExhibit);

const challenge = document.getElementById("challenge");
if (challenge) {
  mountFteChallenge(challenge);
  /**
   * The panel is drawn by this script, so the browser cannot scroll to it on its own when the page
   * opens at #challenge. The two other names were used by earlier catalog links.
   */
  const openChallengeLink = (): void => {
    if (!["#challenge", "#student-adversary", "#attack-challenge"].includes(location.hash)) return;
    if (location.hash !== "#challenge") {
      history.replaceState(null, "", `${location.pathname}${location.search}#challenge`);
    }
    challenge.scrollIntoView({ block: "start" });
  };
  openChallengeLink();
  window.addEventListener("hashchange", openChallengeLink);
}
