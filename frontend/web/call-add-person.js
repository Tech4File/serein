/*
 * SereinAddPerson — the "add person" picker for a live call.
 *
 * The product flow is: a 1:1 call is connected, the caller opens "add person", and the picker
 * lists their accepted contacts. Contacts already in the room are greyed out and not clickable;
 * everyone else can be selected, and the hub invites the selected contact's own devices.
 *
 * Two halves, same as the video stage: `plan()` is pure and testable, `createPicker()` renders it.
 *
 * The honest part: the whole flow is built, but selecting someone cannot add them to a room yet.
 * The call key never changes mid-call (user decision, 2026-10-21: no rekey while a call is live),
 * so a late joiner would have to be handed the *current* call key. That hand-off may only happen to
 * a device, account and app verified as genuine, and that path is not wired. So the picker refuses
 * *before* an invitation is sent, and says why. Sending a ring nobody can answer would be a worse
 * lie than a disabled button.
 */
(function (global) {
  'use strict';

  var MAX_ITEMS = 200;

  var NOT_AVAILABLE =
    'Adding people to a live call is not available yet — the call key never changes while a call is live, so a new device has to be handed the current key, and that hand-off only happens to a verified device, account and app. That path is not wired yet. Nobody has been invited.';

  function text(value) {
    return value === null || value === undefined ? '' : String(value);
  }

  function initials(name) {
    var parts = text(name).trim().split(/\s+/).filter(Boolean);
    if (!parts.length) return '?';
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }

  /**
   * plan({contacts, inCallIds, query, groupCallsAvailable, maxSelectable}) -> view model.
   *
   * contacts: [{id, name, blocked?, deleted?, historyOnly?, deviceCount?}]
   * inCallIds: ids already in the room (greyed out, not selectable)
   */
  function plan(state) {
    var input = state || {};
    var groupCallsAvailable = !!input.groupCallsAvailable;
    var incoming = Array.isArray(input.contacts) ? input.contacts : [];
    var inCall = new Set((input.inCallIds || []).map(function (id) { return text(id); }));
    var query = text(input.query).trim().toLowerCase();

    var items = [];
    var excluded = { inCall: 0, blocked: 0, unavailable: 0, filtered: 0 };
    for (var i = 0; i < incoming.length; i += 1) {
      var contact = incoming[i] || {};
      var id = text(contact.id);
      if (!id) continue;
      if (contact.blocked) { excluded.blocked += 1; continue; }
      // A deleted or history-only contact is not an active contact and must not be offered.
      if (contact.deleted || contact.historyOnly) { excluded.unavailable += 1; continue; }
      if (inCall.has(id)) {
        excluded.inCall += 1;
        items.push({
          id: id,
          name: text(contact.name) || 'Contact',
          initials: initials(contact.name),
          state: 'in_call',
          badge: 'In this call',
          selectable: false,
          reason: 'Already in this call.'
        });
        continue;
      }
      var name = text(contact.name) || 'Contact';
      if (query && name.toLowerCase().indexOf(query) === -1) { excluded.filtered += 1; continue; }
      items.push({
        id: id,
        name: name,
        initials: initials(name),
        state: groupCallsAvailable ? 'selectable' : 'blocked',
        badge: groupCallsAvailable ? null : 'Unavailable',
        // A contact is "selectable" only when adding people is actually possible. The item is
        // still listed, so the user sees who they *would* be able to add.
        selectable: groupCallsAvailable,
        reason: groupCallsAvailable ? null : 'A live call cannot take new people in this build.'
      });
    }

    var selectableCount = items.filter(function (item) { return item.selectable; }).length;
    return {
      items: items.slice(0, MAX_ITEMS),
      truncated: items.length > MAX_ITEMS,
      selectableCount: selectableCount,
      excludedCount: excluded.inCall,
      groupCallsAvailable: groupCallsAvailable,
      notice: groupCallsAvailable
        ? null
        : { tone: 'warn', text: NOT_AVAILABLE },
      action: {
        label: 'Add to call',
        enabled: groupCallsAvailable && selectableCount > 0,
        reason: groupCallsAvailable
          ? (selectableCount > 0 ? null : 'Every accepted contact is already in this call.')
          : NOT_AVAILABLE
      },
      empty: items.length === 0,
      emptyText: query ? 'No accepted contact matches “' + text(input.query).trim() + '”.' : 'No accepted contacts to add.'
    };
  }

  function el(document, tag, className, attrs) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    var map = attrs || {};
    Object.keys(map).forEach(function (key) {
      if (map[key] === null || map[key] === undefined || map[key] === false) return;
      if (key === 'text') node.textContent = map[key];
      else node.setAttribute(key, map[key] === true ? '' : String(map[key]));
    });
    return node;
  }

  function createPicker(options) {
    var opts = options || {};
    var document = opts.document || global.document;
    if (!document) throw new Error('The add-person picker needs a document.');
    var root = opts.root;
    if (!root) throw new Error('The add-person picker needs a root element.');
    var onSelect = typeof opts.onSelect === 'function' ? opts.onSelect : function () {};
    var query = '';
    var view = { query: '', groupCallsAvailable: !!opts.groupCallsAvailable, contacts: [], inCallIds: [] };
    var lastSignature = null;
    var destroyed = false;

    function model() {
      return plan({
        contacts: view.contacts,
        inCallIds: view.inCallIds,
        query: view.query,
        groupCallsAvailable: view.groupCallsAvailable
      });
    }

    function render(next) {
      if (destroyed) return null;
      if (next) view = Object.assign({}, view, next);
      var planned = model();
      var signature = JSON.stringify(planned);
      if (signature === lastSignature) return planned;
      lastSignature = signature;

      while (root.firstChild) root.removeChild(root.firstChild);
      root.setAttribute('data-add-person', 'picker');

      var head = el(document, 'div', 'cap-head');
      var input = el(document, 'input', 'cap-search', {
        type: 'search',
        'aria-label': 'Search accepted contacts',
        placeholder: 'Search contacts'
      });
      input.value = view.query;
      input.addEventListener('input', function (event) {
        view.query = text(event.target.value);
        lastSignature = null;
        render();
      });
      head.appendChild(input);
      root.appendChild(head);

      if (planned.notice) root.appendChild(el(document, 'p', 'cap-notice', { role: 'status', text: planned.notice.text }));

      var list = el(document, 'ul', 'cap-list', { role: 'listbox', 'aria-label': 'Contacts' });
      if (planned.empty) {
        list.appendChild(el(document, 'li', 'cap-empty', { text: planned.emptyText }));
      }
      planned.items.forEach(function (item) {
        var row = el(document, 'li', 'cap-item', {
          'data-contact': item.id,
          'data-state': item.state,
          role: 'option',
          'aria-selected': 'false',
          'aria-disabled': item.selectable ? null : 'true'
        });
        row.appendChild(el(document, 'span', 'cap-initials', { 'aria-hidden': 'true', text: item.initials }));
        var copy = el(document, 'span', 'cap-copy');
        copy.appendChild(el(document, 'span', 'cap-name', { text: item.name }));
        if (item.badge) copy.appendChild(el(document, 'span', 'cap-badge', { text: item.badge }));
        row.appendChild(copy);
        if (!item.selectable) row.disabled = true;
        row.addEventListener('click', function () {
          if (!item.selectable) return;
          onSelect(item.id, item);
        });
        list.appendChild(row);
      });
      root.appendChild(list);

      var action = el(document, 'button', 'btn btn-primary cap-action', {
        type: 'button',
        title: planned.action.reason || 'Add the selected contact to this call'
      });
      action.textContent = planned.action.label;
      if (!planned.action.enabled) action.disabled = true;
      action.addEventListener('click', function () {
        if (!planned.action.enabled) return;
        var first = planned.items.filter(function (item) { return item.selectable; })[0];
        if (first) onSelect(first.id, first);
      });
      root.appendChild(action);

      if (planned.action.reason) {
        root.appendChild(el(document, 'p', 'cap-action-note', { role: 'status', text: planned.action.reason }));
      }
      return planned;
    }

    function destroy() {
      destroyed = true;
      lastSignature = null;
      while (root.firstChild) root.removeChild(root.firstChild);
      root.removeAttribute('data-add-person');
    }

    return { render: render, destroy: destroy, model: model };
  }

  var api = {
    MAX_ITEMS: MAX_ITEMS,
    NOT_AVAILABLE: NOT_AVAILABLE,
    initials: initials,
    plan: plan,
    createPicker: createPicker,
    availability: function () {
      return {
        available: false,
        label: 'ADD PERSON UNAVAILABLE — VERIFIED-DEVICE KEY HAND-OFF NOT WIRED',
        add_member: 'ui_and_hub_control_wired_acceptance_blocked_until_verified_device_key_handoff',
        key_policy: 'call_key_fixed_for_lifetime_no_mid_call_rekey'
      };
    }
  };

  global.SereinAddPerson = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
