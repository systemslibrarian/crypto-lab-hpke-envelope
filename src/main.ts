import './styles.css';
import { mountHpkeEnvelopeChallenge } from './student-challenge';
import { readingSectionMarkup } from './reading';
import { renderBreakIt } from './ui/breakit';
import { renderModes } from './ui/modes';
import { renderNoncePanel } from './ui/nonce';
import { renderPipeline } from './ui/pipeline';
import { renderSigncryption } from './ui/signcryption';
import { renderIntro, renderNonGoals, renderPqPanel, renderScopeStrip } from './ui/statics';
import { LabStore } from './ui/state';

const app = document.getElementById('app');
if (!app) throw new Error('missing #app mount');

const store = new LabStore();

const main = document.createElement('main');
main.className = 'lab-main';
main.append(
  renderIntro(),
  renderPipeline(store),
  renderModes(store),
  renderNoncePanel(store),
  renderBreakIt(store),
  renderSigncryption(),
  renderNonGoals(),
  renderPqPanel(),
  renderScopeStrip(),
);
app.append(main);

const challenge = document.createElement('section');
challenge.id = 'challenge';
challenge.className = 'challenge-shell';
challenge.setAttribute('aria-label', 'Challenge');
app.append(challenge);
mountHpkeEnvelopeChallenge(challenge);

const reading = document.createElement('section');
reading.id = 'lecture-reading';
reading.className = 'lecture-reading';
reading.setAttribute('aria-label', 'Further reading');
reading.setAttribute('aria-labelledby', 'lecture-reading-title');
reading.innerHTML = readingSectionMarkup();
app.append(reading);

function normalizeChallengeHash(): void {
  if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
  history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
  challenge.scrollIntoView({ block: 'start' });
}

normalizeChallengeHash();
window.addEventListener('hashchange', normalizeChallengeHash);
