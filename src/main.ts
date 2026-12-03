import './styles/tokens.css';
import './styles/base.css';
import { startApp } from './app/shell';

const root = document.getElementById('app');
if (!root) {
  throw new Error('Élément racine #app introuvable');
}
startApp(root);
