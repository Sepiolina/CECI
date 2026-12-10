import { mount } from 'svelte';
import './app.css';
import App from './App.svelte';

document.documentElement.dataset.theme = localStorage.getItem('ceci-theme') === 'light' ? 'light' : 'dark';

export default mount(App, { target: document.getElementById('app')! });
