// Does:  Composes the home page from its sections inside the site shell.
// Holds: The page renders to static markup at build time; no section depends on script to show its content.

import { html } from '@lightstart/light/html/core';
import { getStarted } from '../../components/get-started.ts';
import { afterBan } from './after-ban.ts';
import { pageShell } from '../../components/page-shell.ts';
import { coverage } from './coverage.ts';
import { hero } from './hero.ts';
import { pipeline } from './pipeline.ts';
import { questions } from './questions.ts';
import { reasonsBand } from './reasons.ts';

export function homePage() {
  return pageShell(
    '/',
    html`${hero()} ${reasonsBand()} ${pipeline()} ${afterBan()} ${coverage()} ${questions()} ${getStarted()}`,
  );
}
