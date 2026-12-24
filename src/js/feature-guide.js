import { createModal } from "./modal.js";
import { featureGuideLessons, featureGuideEntries, featureGuideRoutes, featureGuideCheck, featureGuideStations } from "./feature-guide-content.js";

// This state contains only public lesson IDs and progress, never wallet data.
export function createFeatureGuideSession(lessons, availableTools) {
  const catalog = new Map(lessons.map((lesson) => [lesson.id, lesson]));
  const tools = new Set(availableTools);
  const completed = new Set();
  let lessonId = null, index = 0, mode = "contents";
  const view = () => ({ mode, lessonId, index, completed: [...completed], tool: mode !== "contents" && tools.has(catalog.get(lessonId)?.tool) ? catalog.get(lessonId).tool : null });
  return {
    view,
    choose(id) {
      if (!catalog.has(id)) { lessonId = null; index = 0; mode = "contents"; return; }
      lessonId = id; index = 0; mode = "lesson";
    },
    contents() { mode = "contents"; },
    resume() { if (lessonId) mode = index === catalog.get(lessonId).steps.length ? "complete" : "lesson"; },
    next() {
      if (mode !== "lesson") return;
      if (++index === catalog.get(lessonId).steps.length) { mode = "complete"; completed.add(lessonId); }
    },
    back() { if (mode !== "contents" && index > 0) { index--; mode = "lesson"; } },
    clear() { lessonId = null; index = 0; mode = "contents"; completed.clear(); },
  };
}

export function initFeatureGuide({ t: hodlTText, availableTools, onOpenTool, win = window }) {
  const session = createFeatureGuideSession(featureGuideLessons(), availableTools);
  let modal = null, active = true, route = null;
  const element = (tag, text = "", className = "", id = "") => {
    const node = document.createElement(tag);
    node.textContent = text;
    if (className) node.className = className;
    if (id) node.id = id;
    return node;
  };
  const button = (text, action, id = "", lesson = "") => {
    const node = element("button", text, "btn secondary", id);
    node.type = "button";
    node.dataset.guideAction = action;
    if (lesson) node.dataset.guideLesson = lesson;
    return node;
  };
  const close = () => modal?.hide();
  const nextRouteLesson = (view) => route?.lessons[route.lessons.indexOf(view.lessonId) + 1];
  const ensureModal = () => {
    if (modal) return;
    modal = createModal({
      id: "feature-guide-overlay", className: "feature-guide-overlay",
      card: '<section class="modal-card feature-guide-card" id="feature-guide-dialog" role="dialog" aria-modal="true" aria-labelledby="guide-title"></section>',
      // Keep a programmatically focused heading or answer in its DOM position
      // for the next Tab, without adding either to ordinary keyboard traversal.
      focusables: () => [...modal.overlay.querySelectorAll("button, summary, a[href], #guide-focus, #guide-feedback")].filter((node) => !node.disabled && !node.closest("[hidden]") && (!["guide-focus", "guide-feedback"].includes(node.id) || node === document.activeElement) && (node.tagName === "SUMMARY" || !node.closest("details") || node.closest("details").open)),
      onDismiss: close,
    });
    // Every word is rendered through a text sink, including catalog values.
    modal.overlay.setAttribute("data-i18n-skip", "");
  };
  const render = () => {
    const card = document.getElementById("feature-guide-dialog");
    const view = session.view();
    const lessons = featureGuideLessons(hodlTText);
    const lesson = lessons.find((item) => item.id === view.lessonId);
    // Header and live region persist across renders: a status node is announced
    // reliably only when it already exists before its text changes.
    if (!card.firstElementChild) {
      const header = element("div", "", "row");
      header.append(element("h2", "", "modal-title", "guide-title"), button("", "close", "guide-close"));
      const status = element("p", "", "field-note", "guide-progress");
      status.setAttribute("role", "status");
      status.setAttribute("aria-live", "polite");
      card.append(header, status);
    }
    document.getElementById("guide-title").textContent = view.mode === "contents" ? hodlTText("EntropyLab guide") : lesson.title;
    document.getElementById("guide-close").textContent = hodlTText("Close");
    let progress = "";
    const content = element("div", "", "guide-content", "guide-content");
    const footer = element("div", "", "row modal-actions");
    let focus;
    if (view.mode === "contents") {
      const intro = element("p", hodlTText("Small lessons, at your pace. Start with the basics or pick a feature. No wallet secrets are needed. Your place is kept only until this page is reloaded or left."));
      content.append(intro);
      if (lesson && view.index < lesson.steps.length) content.append(button(hodlTText("Continue learning: {lesson}", { lesson: lesson.title }), "resume", "guide-resume"));
      else if (lesson && nextRouteLesson(view)) {
        const next = lessons.find(item => item.id === nextRouteLesson(view));
        content.append(button(hodlTText("Continue route: {lesson}", { lesson: next.title }), "continue-route", "guide-continue-route"));
      }
      content.append(element("p", hodlTText("Read {count} of {total} lessons this session", { count: view.completed.length, total: lessons.length }), "field-note", "guide-session-progress"));
      const choices = (items, action, prefix) => {
        const list = element("div", "", "guide-lessons");
        for (const item of items) {
          const choice = button("", action, `${prefix}${item.id}`, item.id);
          choice.append(element("strong", item.title));
          if (item.summary) choice.append(element("span", item.summary, "muted"));
          if (view.completed.includes(item.id)) choice.append(element("span", hodlTText("Read this session"), "field-note"));
          list.append(choice);
        }
        return list;
      };
      focus = element("h3", hodlTText("What would you like to understand?"));
      content.append(focus, choices(featureGuideRoutes(hodlTText), "route", "guide-route-"));
      const browse = element("details", "", "", "guide-browse");
      browse.append(element("summary", hodlTText("Browse all lessons")), choices(lessons, "choose", "guide-lesson-"));
      content.append(browse);
    } else {
      footer.append(button(hodlTText("Contents"), "contents", "guide-contents"));
      // Whole-sentence keys so translators can reorder every part.
      const place = { step: view.index + 1, total: lesson.steps.length, lesson: lesson.title, route: route?.title, lessonNumber: route?.lessons.indexOf(view.lessonId) + 1, lessonTotal: route?.lessons.length };
      if (route) progress = view.mode === "complete" ? hodlTText("{route} · Lesson {lessonNumber} of {lessonTotal} · Lesson finished", place) : hodlTText("{route} · Lesson {lessonNumber} of {lessonTotal} · Step {step} of {total}", place);
      else progress = view.mode === "complete" ? hodlTText("Lesson finished") : hodlTText("Step {step} of {total}", place);
      const currentStep = lesson.steps[view.index];
      let story;
      if (currentStep?.diagramStage) {
        story = element("details", "", "", "guide-story");
        story.append(element("summary", hodlTText("See how the pieces fit")));
        const chain = element("ol", "", "guide-chain");
        const labels = [hodlTText("Your input"), hodlTText("Recovery material"), hodlTText("Keys"), hodlTText("Addresses")];
        const stages = ["input", "recovery", "keys", "addresses"];
        labels.forEach((label, index) => { const node = element("li", label); node.dataset.guideStage = stages[index]; if (stages[index] === currentStep.diagramStage) node.setAttribute("aria-current", "step"); chain.append(node); });
        story.append(chain, element("p", hodlTText("Your input follows a deterministic recipe into recovery material, keys, and addresses. Settings affect the recipe. This diagram calculates nothing."), "field-note"));
      }
      if (view.mode === "complete") {
        content.dataset.guideComplete = lesson.id;
        focus = element("h3", hodlTText("A little clearer, one lesson at a time"));
        content.append(focus, element("p", hodlTText("You can revisit this lesson whenever you like. Reading a lesson does not certify a wallet, device, or transaction safe.")));
        const finishActions = element("div", "", "row", "guide-finish-actions");
        const nextId = nextRouteLesson(view);
        if (nextId) {
          const next = button(hodlTText("Continue route: {lesson}", { lesson: lessons.find(item => item.id === nextId).title }), "route-next", "guide-route-next", nextId);
          next.className = "btn primary";
          finishActions.append(next);
        }
        finishActions.append(button(hodlTText("Read this lesson again"), "restart", "guide-restart"));
        content.append(finishActions);
        const browse = element("details", "", "", "guide-finish-browse");
        browse.append(element("summary", hodlTText("Choose another lesson")));
        const links = element("div", "", "guide-lessons", "guide-finish-lessons");
        for (const item of lessons.filter(item => item.id !== lesson.id && item.id !== nextId)) {
          links.append(button(item.title, "choose", `guide-finish-${item.id}`, item.id));
        }
        browse.append(links);
        content.append(browse);
      } else {
        const step = lesson.steps[view.index];
        const body = element("section", "", "guide-step", "guide-step");
        body.dataset.guideStep = step.id;
        focus = element("h3", step.title);
        body.append(focus);
        const stationTab = view.index === 0 ? featureGuideStations(hodlTText).find((tab) => tab.stations.length > 1 && tab.stations.some((station) => station.lesson === lesson.id)) : null;
        if (stationTab) {
          const stations = element("ul", "", "", "guide-stations");
          stations.dataset.guideStations = stationTab.id;
          for (const station of stationTab.stations) {
            const item = element("li");
            item.dataset.guideStation = station.lesson;
            item.append(element("strong", station.name));
            if (station.lesson === lesson.id) {
              item.setAttribute("aria-current", "true");
              item.append(element("p", hodlTText("This station"), "field-note"));
            }
            item.append(element("p", station.line));
            stations.append(item);
          }
          if (step.id === "seedqr-paper") {
            const directory = element("details");
            directory.append(element("summary", hodlTText("Tool overview")), stations);
            body.append(directory);
          } else body.append(stations);
        }
        body.append(element("p", step.body));
        if (step.topics) {
          const overview = element("details", "", "", "guide-tool-overview");
          overview.append(element("summary", hodlTText("Tool overview")));
          const topics = element("ul", "", "", "guide-topics");
          for (const topic of step.topics) topics.append(element("li", topic));
          overview.append(topics);
          body.append(overview);
        }
        if (step.id === "basics-safety") {
          // A deliberate external navigation, never a runtime request or translated URL.
          const link = element("a", hodlTText("Verifying the download (online README)"), "", "guide-download-verification");
          link.setAttribute("href", "https://github.com/OogaBoogaX/entropylab#verifying-the-download");
          link.setAttribute("target", "_blank");
          link.setAttribute("rel", "noopener noreferrer");
          const instructions = element("p");
          instructions.append(link);
          const verify = element("details", "", "", "guide-verify");
          verify.append(element("summary", hodlTText("Before real funds: verify your download")), element("p", hodlTText("For real recovery material, use a trusted computer isolated from all networks, and first verify your copy. A checksum is a fingerprint of the file: matching SHA256SUMS.txt shows the bytes are intact. Build provenance is a record of where the file was built: the GitHub/Sigstore artifact attestation shows the project's CI built these exact bytes. The checksum list alone does not prove who made the file.")), instructions, element("p", hodlTText("Opens GitHub in a new tab only when you choose the link. Read the instructions while connected, before moving the verified file to an offline computer. The lesson itself remains available offline."), "field-note"));
          body.append(verify);
        }
        if (step.example) body.append(element("p", step.example, "edge-note is-info"));
        const check = element("div", "", "guide-note");
        check.append(element("h4", hodlTText("What to check"), "label"), element("p", step.check));
        const limit = element("div", "", "guide-note");
        limit.append(element("h4", hodlTText("Limits"), "label"), element("p", step.limit, "edge-note is-muted"));
        body.append(check, limit);
        if (step.term) {
          const details = element("details");
          details.append(element("summary", hodlTText("Explain this word: {word}", { word: step.term[0] })), element("p", step.term[1]));
          body.append(details);
        }
        if (story) body.append(story);
        content.append(body);
      }
      const quiz = featureGuideCheck(currentStep?.id, hodlTText);
      if (quiz && view.mode === "lesson") {
        const details = element("details", "", "", "guide-check");
        details.append(element("summary", hodlTText("Try a quick check (optional)")), element("p", quiz[0]));
        const answers = element("div", "", "row");
        quiz[1].forEach((answer, index) => answers.append(button(answer, "answer", `guide-answer-${index}`, String(index))));
        const feedback = element("p", "", "field-note", "guide-feedback");
        feedback.setAttribute("role", "status");
        feedback.setAttribute("aria-live", "polite");
        feedback.tabIndex = -1;
        details.append(answers, feedback);
        content.append(details);
      }
      const actions = element("div", "", "modal-actions-end");
      const back = button(hodlTText("Back"), "back", "guide-back");
      back.disabled = view.index === 0;
      actions.append(back);
      if (view.mode === "lesson") actions.append(button(hodlTText(view.index + 1 === lesson.steps.length ? "Finish lesson" : "Next"), "next", "guide-next"));
      const next = actions.querySelector("#guide-next");
      if (next) next.className = "btn primary";
      footer.append(actions);
      if (view.tool) {
        const open = button(hodlTText("Open this tool"), "open-tool", "guide-open-tool");
        content.append(open, element("p", hodlTText("Uses normal tool navigation and changes displayed results. Vanity runs its usual timing sample. No search or derivation starts."), "field-note"));
      }
    }
    focus.id = "guide-focus";
    focus.tabIndex = -1;
    const status = document.getElementById("guide-progress");
    if (status.textContent !== progress) status.textContent = progress;
    status.hidden = !progress;
    for (const node of [...card.children].slice(2)) node.remove();
    card.append(content, footer);
    return focus;
  };
  const open = (id, opener) => {
    if (!active) return;
    ensureModal();
    // The Basics entry is the beginner route, so its finish offers the next lesson.
    if (id) { route = id === "basics" ? featureGuideRoutes(hodlTText)[0] : null; session.choose(id); } else session.contents();
    modal.show(render(), opener);
  };
  const click = (event) => {
    if (!active) return;
    const entry = event.target.closest?.("[data-guide-open]");
    if (entry) { open(entry.dataset.guideOpen, entry); return; }
    const control = event.target.closest?.("[data-guide-action]");
    if (!control || control.disabled || !modal?.isOpen() || !control.closest("#feature-guide-dialog")) return;
    const action = control.dataset.guideAction;
    if (action === "close") { close(); return; }
    if (action === "open-tool") {
      const view = session.view();
      if (view.tool) { modal.hide({ restoreFocus: false }); onOpenTool(view.tool, view.lessonId); }
      return;
    }
    if (action === "answer") {
      const quiz = featureGuideCheck(featureGuideLessons().find(item => item.id === session.view().lessonId)?.steps[session.view().index]?.id, hodlTText);
      if (!quiz) return;
      const feedback = document.getElementById("guide-feedback");
      const correct = Number(control.dataset.guideLesson) === quiz[2];
      feedback.dataset.guideCorrect = String(correct);
      feedback.textContent = correct ? hodlTText("That's right. {explanation}", { explanation: quiz[3] }) : hodlTText("Take another look. {explanation}", { explanation: quiz[3] });
      feedback.focus();
      feedback.scrollIntoView?.({ block: "nearest" });
      return;
    }
    if (action === "route") {
      route = featureGuideRoutes(hodlTText).find(item => item.id === control.dataset.guideLesson) ?? null;
      if (!route) return;
      session.choose(route.lessons[0]);
    }
    else if (["route-next", "continue-route"].includes(action)) {
      const view = session.view();
      const id = nextRouteLesson(view);
      const lesson = featureGuideLessons().find(item => item.id === view.lessonId);
      if (!id || view.index !== lesson?.steps.length) return;
      session.choose(id);
    }
    else if (action === "choose") { route = null; session.choose(control.dataset.guideLesson); }
    else if (action === "restart") session.choose(session.view().lessonId);
    else if (action === "contents") session.contents();
    else if (["back", "next", "resume"].includes(action)) session[action]();
    else return;
    render().focus();
  };
  document.addEventListener("click", click);
  for (const [id, lesson] of featureGuideEntries) {
    const intro = document.getElementById(id);
    if (!intro) continue;
    const entry = element("button", hodlTText("Explain this tool"), "btn secondary guide-explain");
    entry.type = "button";
    entry.dataset.guideOpen = lesson;
    intro.append(entry);
  }
  win.addEventListener("pagehide", () => {
    active = false;
    session.clear();
    route = null;
    modal?.hide({ restoreFocus: false });
    document.getElementById("feature-guide-dialog")?.replaceChildren();
  });
  win.addEventListener("pageshow", (event) => { if (event.persisted) active = true; });
  return {
    open, isOpen: () => modal?.isOpen() ?? false,
    refresh() {
      for (const entry of document.querySelectorAll("[data-guide-open]")) {
        if (entry.hasAttribute("data-guide-custom-label")) continue;
        if (entry.dataset.guideOpen === "basics") entry.textContent = hodlTText("Basics");
        else if (entry.dataset.guideOpen) entry.textContent = hodlTText("Explain this tool");
        else entry.textContent = hodlTText("Guide");
      }
      if (route) route = featureGuideRoutes(hodlTText).find(item => item.id === route.id);
      if (active && modal?.isOpen()) {
        const id = document.activeElement?.id;
        render();
        document.getElementById(id)?.focus();
      }
    },
  };
}
