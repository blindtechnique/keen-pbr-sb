"use strict";

const byId = id => document.getElementById(id);
const tv = byId("tv");
const video = byId("video");
const device = byId("device");
const domain = byId("domain");
const down = byId("down");
const apply = byId("apply");
const theme = byId("theme");
let saved;

function render() {
  const tvRule = device.value === "tv" && saved.tv !== "skip";
  const listRule = domain.value === "video" && saved.video !== "skip";
  const choice = tvRule ? saved.tv : listRule ? saved.video : "wan";
  byId("route").textContent = choice === "wan" ? "Напрямую · WAN"
    : down.checked ? "Группа VPN → Резервный туннель" : "Группа VPN → Основной туннель";
  byId("reason").textContent = tvRule ? "Правило 1 · Телевизор"
    : listRule ? "Правило 2 · Список «Видео»" : "Нет совпадения · обычный маршрут";
  apply.disabled = tv.value === saved.tv && video.value === saved.video;
  byId("draft").textContent = apply.disabled ? "" : "Пока показан маршрут до применения изменений.";
}

function commit() {
  saved = { tv: tv.value, video: video.value };
  render();
}

function reset() {
  for (const select of [tv, video, device, domain]) select.selectedIndex = 0;
  down.checked = false;
  commit();
}

for (const input of [tv, video, device, domain, down]) input.addEventListener("change", render);
apply.addEventListener("click", commit);
byId("reset").addEventListener("click", reset);
theme.addEventListener("click", () => {
  const dark = document.body.classList.toggle("dark");
  theme.setAttribute("aria-pressed", String(dark));
});
reset();
