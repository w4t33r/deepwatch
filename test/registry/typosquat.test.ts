import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { POPULAR } from '../../src/registry/popular.ts';
import { oneEditApart, popularIndex, typosquatOf } from '../../src/registry/typosquat.ts';

const index = popularIndex(['cross-env', 'lodash', 'express', 'mocha', 'mongoose', 'nodemailer', 'babel-cli', 'react', 'glob', 'ws']);
const target = (name: string) => typosquatOf(name, index)?.target;
const how = (name: string) => typosquatOf(name, index)?.how;

describe('typosquatOf', () => {
  it('catches names that differ only by separators', () => {
    assert.equal(target('crossenv'), 'cross-env');
    assert.equal(target('cross_env'), 'cross-env');
    assert.equal(target('babelcli'), 'babel-cli');
    assert.equal(how('crossenv'), 'only separators differ');
  });

  it('catches a popular name with "js" or "node" around it', () => {
    assert.equal(target('cross-env.js'), 'cross-env');
    assert.equal(target('nodemailer-js'), 'nodemailer');
    assert.equal(target('node-lodash'), 'lodash');
    assert.equal(target('react.js'), 'react');
    assert.equal(target('ws.js'), undefined, 'too short a name to strip down to');
  });

  it('catches look-alike letters and one-letter typos in longer names', () => {
    assert.equal(target('rnocha'), 'mocha');
    assert.equal(target('1odash'), 'lodash');
    assert.equal(target('mongose'), 'mongoose');
    assert.equal(target('expres'), 'express', 'a dropped letter');
    assert.equal(target('exrpess'), 'express', 'swapped neighbours');
    assert.equal(target('lodahs'), 'lodash');
  });

  it('leaves popular names, short names and common plural or numbered forms alone', () => {
    assert.equal(target('lodash'), undefined);
    assert.equal(target('reakt'), undefined, 'shorter than 6: one letter from too many names');
    assert.equal(target('lodashs'), undefined, 'a trailing s is a common legitimate name');
    assert.equal(target('express2'), undefined, 'so is a trailing digit');
    assert.equal(target('@acme/lodash'), undefined, 'a scope is not a typo');
  });

  it('uses the shipped list by default, and never flags a name on it', () => {
    assert.ok(POPULAR.length > 5000);
    assert.equal(typosquatOf('crossenv')?.target, 'cross-env');
    for (const name of POPULAR.slice(0, 500)) assert.equal(typosquatOf(name), undefined, name);
  });
});

describe('typosquat points', () => {
  it('stay below what a fresh release lifts to a failing 50', async () => {
    const { TYPOSQUAT_POINTS } = await import('../../src/registry/typosquat.ts');
    const { SIGNAL_POINTS } = await import('../../src/registry/signals.ts');
    const { SUSPECT_THRESHOLD } = await import('../../src/score.ts');
    assert.ok(TYPOSQUAT_POINTS + SIGNAL_POINTS.fresh < SUSPECT_THRESHOLD);
    assert.ok(TYPOSQUAT_POINTS + SIGNAL_POINTS.newInstallScript >= SUSPECT_THRESHOLD);
  });
});

describe('oneEditApart', () => {
  it('counts one insertion, deletion, substitution or neighbour swap', () => {
    assert.equal(oneEditApart('expres', 'express'), true);
    assert.equal(oneEditApart('expresss', 'express'), false, 'a trailing s added');
    assert.equal(oneEditApart('exprexs', 'express'), true);
    assert.equal(oneEditApart('epxress', 'express'), true);
    assert.equal(oneEditApart('xpresse', 'express'), false);
    assert.equal(oneEditApart('express', 'express'), false);
  });
});
