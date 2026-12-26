'use strict';
// 0.5.86-dev — the "add person" picker.
//
// The rules this pins:
//   * only accepted contacts are offered (not blocked, deleted or history-only);
//   * a contact already in the room is listed, greyed out, and cannot be selected;
//   * search filters by name and says so when nothing matches;
//   * while group calling is unavailable, nothing is selectable, the action is disabled, and the
//     notice explains that nobody was invited — the picker must not ring a phone that cannot
//     answer.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = path.join(__dirname, '..', 'call-add-person.js');

function load() {
  const sandbox = { console, module: { exports: {} } };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(SOURCE, 'utf8'), sandbox, { filename: 'call-add-person.js' });
  assert.ok(sandbox.SereinAddPerson, 'the picker module registered itself');
  return sandbox.SereinAddPerson;
}

const CONTACTS = [
  { id: 'u-bob', name: 'Bob Stone' },
  { id: 'u-carol', name: 'Carol Diaz' },
  { id: 'u-dev', name: 'Dev Patel' },
  { id: 'u-blocked', name: 'Blocked Person', blocked: true },
  { id: 'u-gone', name: 'Deleted Person', deleted: true },
  { id: 'u-archive', name: 'Archived Person', historyOnly: true }
];

class FakeNode {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.className = '';
    this.attributes = {};
    this.children = [];
    this.listeners = {};
    this.textContent = '';
    this.value = '';
    this.disabled = false;
  }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  removeAttribute(name) { delete this.attributes[name]; }
  getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null; }
  appendChild(child) { this.children.push(child); return child; }
  removeChild(child) {
    const index = this.children.indexOf(child);
    if (index < 0) throw new Error('removeChild: not a child');
    this.children.splice(index, 1);
    return child;
  }
  get firstChild() { return this.children[0] || null; }
  addEventListener(type, handler) { (this.listeners[type] = this.listeners[type] || []).push(handler); }
  click() { (this.listeners.click || []).forEach(handler => handler({ preventDefault() {} })); }
  input(value) { this.value = value; (this.listeners.input || []).forEach(handler => handler({ target: { value } })); }
  all(predicate) {
    const out = [];
    (function walk(node) {
      node.children.forEach(child => { if (predicate(child)) out.push(child); walk(child); });
    })(this);
    return out;
  }
  byClass(name) { return this.all(node => node.className.split(/\s+/).includes(name)); }
}

function fakeDocument() { return { createElement: tag => new FakeNode(tag) }; }

test('only accepted contacts are offered, and people already in the call are greyed out', () => {
  const addPerson = load();
  const model = addPerson.plan({
    contacts: CONTACTS,
    inCallIds: ['u-bob'],
    groupCallsAvailable: true
  });
  const ids = model.items.map(item => item.id);
  assert.deepEqual(ids, ['u-bob', 'u-carol', 'u-dev'], 'blocked, deleted and archived contacts are not offered');

  const bob = model.items.find(item => item.id === 'u-bob');
  assert.equal(bob.state, 'in_call');
  assert.equal(bob.selectable, false);
  assert.equal(bob.badge, 'In this call');
  assert.equal(bob.reason, 'Already in this call.');

  const carol = model.items.find(item => item.id === 'u-carol');
  assert.equal(carol.selectable, true, 'when group calls work, everyone else is selectable');
  assert.equal(model.selectableCount, 2);
  assert.equal(model.action.enabled, true);
  assert.equal(model.excludedCount, 1);
});

test('while group calling is unavailable nothing can be selected and nobody is invited', () => {
  const addPerson = load();
  const model = addPerson.plan({ contacts: CONTACTS, inCallIds: ['u-bob'], groupCallsAvailable: false });
  assert.equal(model.groupCallsAvailable, false);
  assert.equal(model.selectableCount, 0);
  assert.equal(model.action.enabled, false);
  assert.match(model.action.reason, /Nobody has been invited/);
  assert.deepEqual(model.notice, { tone: 'warn', text: addPerson.NOT_AVAILABLE });
  assert.ok(model.items.every(item => item.state !== 'selectable'));
  assert.equal(model.items.find(item => item.id === 'u-carol').badge, 'Unavailable');
});

test('search narrows the list and says when nothing matches', () => {
  const addPerson = load();
  const filtered = addPerson.plan({ contacts: CONTACTS, query: 'car', groupCallsAvailable: true });
  assert.deepEqual(filtered.items.map(item => item.id), ['u-carol']);

  const none = addPerson.plan({ contacts: CONTACTS, query: 'zzz', groupCallsAvailable: true });
  assert.equal(none.empty, true);
  assert.equal(none.emptyText, 'No accepted contact matches “zzz”.');
  assert.equal(none.action.enabled, false);
  assert.match(none.action.reason, /already in this call/);
});

test('a call with nobody left to add says so instead of offering a dead button', () => {
  const addPerson = load();
  const model = addPerson.plan({
    contacts: [{ id: 'u-bob', name: 'Bob Stone' }],
    inCallIds: ['u-bob'],
    groupCallsAvailable: true
  });
  assert.equal(model.selectableCount, 0);
  assert.equal(model.action.enabled, false);
  assert.equal(model.action.reason, 'Every accepted contact is already in this call.');
});

test('the picker renders rows, filters live, and only fires on a selectable row', () => {
  const addPerson = load();
  const document = fakeDocument();
  const root = new FakeNode('div');
  const selected = [];
  const picker = addPerson.createPicker({
    document,
    root,
    groupCallsAvailable: false,
    onSelect: id => selected.push(id)
  });

  picker.render({ contacts: CONTACTS, inCallIds: ['u-bob'] });
  assert.equal(root.byClass('cap-item').length, 3);
  assert.equal(root.byClass('cap-notice')[0].textContent, addPerson.NOT_AVAILABLE);
  assert.equal(root.byClass('cap-action')[0].disabled, true);
  assert.match(root.byClass('cap-action-note')[0].textContent, /Nobody has been invited/);

  const inCallRow = root.byClass('cap-item').find(row => row.getAttribute('data-contact') === 'u-bob');
  assert.equal(inCallRow.getAttribute('aria-disabled'), 'true');
  inCallRow.click();
  assert.deepEqual(selected, [], 'an in-call contact cannot be selected');

  const carolRow = root.byClass('cap-item').find(row => row.getAttribute('data-contact') === 'u-carol');
  carolRow.click();
  assert.deepEqual(selected, [], 'with group calling unavailable, even an eligible row does nothing');

  picker.destroy();
  assert.equal(root.children.length, 0);
});

test('with group calling available the picker really selects a contact', () => {
  const addPerson = load();
  const document = fakeDocument();
  const root = new FakeNode('div');
  const selected = [];
  const picker = addPerson.createPicker({
    document,
    root,
    groupCallsAvailable: true,
    onSelect: (id, item) => selected.push([id, item.name])
  });
  picker.render({ contacts: CONTACTS, inCallIds: [] });
  const rows = root.byClass('cap-item');
  assert.equal(rows.length, 3);
  rows.find(row => row.getAttribute('data-contact') === 'u-dev').click();
  assert.deepEqual(selected, [['u-dev', 'Dev Patel']]);

  // The action button adds the first selectable contact, which is a real choice in a one-shot
  // dialog: the row click is the precise path, the button is the fast path.
  root.byClass('cap-action')[0].click();
  assert.deepEqual(selected, [['u-dev', 'Dev Patel'], ['u-bob', 'Bob Stone']]);

  const search = root.byClass('cap-search')[0];
  search.input('car');
  assert.equal(root.byClass('cap-item').length, 1);
  picker.destroy();
});

test('the module reports availability honestly from room WASM exports', () => {
  const addPerson = load();
  const unavailable = addPerson.availability(false);
  assert.equal(unavailable.available, false);
  assert.equal(unavailable.label, 'ADD PERSON UNAVAILABLE — REBUILT ROOM WASM EXPORTS REQUIRED');
  assert.match(unavailable.add_member, /ui_and_hub_wired_waiting_for_rebuilt_room_wasm/);
  const available = addPerson.availability(true);
  assert.equal(available.available, true);
  assert.equal(available.label, 'ADD PERSON READY — STAGED SENDER-KEY ROOM WIRED (UNVERIFIED LIVE)');
  assert.equal(available.add_member, 'wired_staged_sender_key_epoch_cutover');
  // Approved group design uses endpoint sender keys with a fresh epoch on each membership
  // change; no build may repeat the obsolete fixed-for-lifetime call key claim.
  assert.equal(unavailable.key_policy, 'endpoint_sender_keys_new_epoch_per_membership_change');
  assert.equal(addPerson.initials('Carol Diaz'), 'CD');
  assert.equal(addPerson.initials(''), '?');
});

test('the page loads the picker and wires it to the call surface', () => {
  const index = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  const app = fs.readFileSync(path.join(__dirname, '..', 'app.js'), 'utf8');
  assert.equal((index.match(/call-add-person\.js\?v=/g) || []).length, 1, 'script tag present once');
  assert.equal((index.match(/call-room-session\.js\?v=/g) || []).length, 1, 'room session script tag present once');
  assert.ok(/id="addPersonDialog"/.test(index), 'the dialog exists');
  assert.ok(/id="addPersonPicker"/.test(index), 'the mount point exists');
  assert.ok(/id="callAddPerson"/.test(index), 'the call surface has an add-person control');
  assert.ok(/openAddPerson/.test(app) && /closeAddPerson/.test(app), 'app.js opens and closes it');
  assert.ok(/addMember\(/.test(app), 'app.js sends kind-10 add_member invitations');
  assert.ok(/add-person-picker/.test(fs.readFileSync(path.join(__dirname, '..', 'experience.css'), 'utf8')),
    'the picker is styled');
});
