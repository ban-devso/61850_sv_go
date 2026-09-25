import { mount } from "svelte";
import "./app.css";
import App from "./App.svelte";
import { app, applyTheme } from "./lib/state.svelte";

applyTheme(app.theme);

export default mount(App, { target: document.getElementById("app")! });
