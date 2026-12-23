import './styles.css';
import { mountHpkeEnvelopeChallenge } from './student-challenge';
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

// The page end (Further reading, Related demos, the scripture footer) is static in index.html;
// the exhibits and the Challenge panel go in front of it, in the content column of #app.
const pageEnd = document.getElementById('further-reading');
if (!pageEnd || pageEnd.parentElement !== app) throw new Error('missing #further-reading in #app');

const intro = renderIntro();
// Exhibits 01 to 07 of the exhibit strip, in page order; each id is the strip link's target.
const exhibits = [
  renderPipeline(store),
  renderModes(store),
  renderNoncePanel(store),
  renderBreakIt(store),
  renderSigncryption(),
  renderNonGoals(),
  renderPqPanel(),
];
exhibits.forEach((section, index) => {
  section.id = `exhibit-${index + 1}`;
});

const main = document.createElement('main');
main.className = 'lab-main';
main.append(intro, ...exhibits, renderScopeStrip());
app.insertBefore(main, pageEnd);

const challenge = document.createElement('section');
challenge.id = 'challenge';
challenge.className = 'challenge-shell';
challenge.setAttribute('aria-label', 'Challenge');
app.insertBefore(challenge, pageEnd);
mountHpkeEnvelopeChallenge(challenge);

function normalizeChallengeHash(): void {
  if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
  history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
  challenge.scrollIntoView({ block: 'start' });
}

normalizeChallengeHash();
window.addEventListener('hashchange', normalizeChallengeHash);

// The exhibit strip underlines the exhibit being read: the last one whose top has passed just
// under the sticky top bar (each target's scroll-margin-top is 5rem).
function trackExhibitStrip(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
  const targets = links.map((link) => document.getElementById(link.hash.slice(1)));
  let frame = 0;
  const update = (): void => {
    frame = 0;
    let current = -1;
    targets.forEach((target, index) => {
      if (target && target.getBoundingClientRect().top <= 96) current = index;
    });
    links.forEach((link, index) => {
      if (index === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  };
  window.addEventListener(
    'scroll',
    () => {
      if (!frame) frame = requestAnimationFrame(update);
    },
    { passive: true },
  );
  update();
}
trackExhibitStrip();
