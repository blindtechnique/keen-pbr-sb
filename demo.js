"use strict";

const byId = id => document.getElementById(id);
const tv = byId("tv");
const video = byId("video");
const device = byId("device");
const domain = byId("domain");
const evening = byId("evening");
const time = byId("time");
const down = byId("down");
const apply = byId("apply");
const theme = byId("theme");
let saved;

function render() {
  const tvRule = device.value === "tv" && saved.tv !== "skip";
  const matchesVideo = domain.value === "video" && saved.video !== "skip";
  const inWindow = !saved.evening || time.value >= "19:00" || time.value < "01:00";
  const listRule = matchesVideo && inWindow;
  const choice = tvRule ? saved.tv : listRule ? saved.video : "wan";
  byId("route").textContent = choice === "wan" ? "Напрямую · WAN"
    : down.checked ? "Группа VPN → Резервный туннель" : "Группа VPN → Основной туннель";
  byId("reason").textContent = tvRule ? "Правило 1 · Телевизор"
    : listRule ? "Правило 2 · Список «Видео»"
    : matchesVideo ? "Правило «Видео» сейчас не действует · обычный маршрут"
    : "Нет совпадения · обычный маршрут";
  apply.disabled = tv.value === saved.tv && video.value === saved.video && evening.checked === saved.evening;
  byId("draft").textContent = apply.disabled ? "" : "Пока показан маршрут до применения изменений.";
}

function commit() {
  saved = { tv: tv.value, video: video.value, evening: evening.checked };
  render();
}

function reset() {
  for (const select of [tv, video, device, domain, time]) select.selectedIndex = 0;
  evening.checked = false;
  down.checked = false;
  commit();
}

for (const input of [tv, video, device, domain, down, time, evening]) input.addEventListener("change", render);
apply.addEventListener("click", commit);
byId("reset").addEventListener("click", reset);
theme.addEventListener("click", () => {
  const dark = document.body.classList.toggle("dark");
  theme.setAttribute("aria-pressed", String(dark));
});
reset();
