// Demo page: none of the sample links open, so it's safe to click around.
(() => {
  "use strict";
  const note = document.getElementById("note");
  let timer = null;
  document.addEventListener("click", e => {
    const a = e.target instanceof Element && e.target.closest("a[href]");
    if (!a) return;
    e.preventDefault();
    note.hidden = false;
    clearTimeout(timer);
    timer = setTimeout(() => { note.hidden = true; }, 1500);
  });
})();
