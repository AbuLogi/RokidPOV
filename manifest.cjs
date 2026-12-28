// Run with Node.js to generate the Android binary XML and readable source.
// This writer covers only the declarations below. It has no SDK dependencies.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const namespace = 'http://schemas.android.com/apk/res/android';
const theme = '@android:style/Theme.Material.NoActionBar.Fullscreen';

// Android framework resource IDs from frameworks/base/core/res/res/values/public-final.xml
const ids = {
  theme: 0x01010000, label: 0x01010001, name: 0x01010003, exported: 0x01010010,
  minSdkVersion: 0x0101020c, versionCode: 0x0101021b, versionName: 0x0101021c,
  targetSdkVersion: 0x01010270, allowBackup: 0x01010280, required: 0x0101028e
};

const manifest = ['manifest', { versionCode: 1, versionName: '1.0', package: 'com.local.rokidpov' }, [
  ['uses-sdk', { minSdkVersion: 26, targetSdkVersion: 31 }],
  ['uses-permission', { name: 'android.permission.CAMERA' }],
  ['uses-permission', { name: 'android.permission.INTERNET' }],
  ['uses-feature', { name: 'android.hardware.camera', required: false }],
  ['uses-feature', { name: 'android.hardware.camera.autofocus', required: false }],
  ['uses-feature', { name: 'android.hardware.touchscreen', required: false }],
  ['application', { theme, label: 'Local POV', allowBackup: false }, [
    ['activity', { name: 'com.local.rokidpov.MainActivity', exported: true }, [
      ['intent-filter', {}, [
        ['action', { name: 'android.intent.action.MAIN' }],
        ['category', { name: 'android.intent.category.LAUNCHER' }]
      ]]
    ]]
  ]]
]];

function u16(n) { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; }
function u32(n) { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; }
function chunk(type, header, contents) {
  const body = Buffer.concat([...header, ...contents]);
  const headerSize = 8 + header.reduce((n, b) => n + b.length, 0);
  assert.equal(body.length % 4, 0);
  return Buffer.concat([u16(type), u16(headerSize), u32(8 + body.length), body]);
}

// The initial pool entries correspond to the framework IDs in the resource map.
const strings = Object.keys(ids);
function ref(s) {
  if (!strings.includes(s)) strings.push(s);
  return u32(strings.indexOf(s));
}
function stringPool() {
  const offsets = [], blobs = [];
  let offset = 0;
  for (const s of strings) {
    assert(s.length < 0x8000);
    const blob = Buffer.concat([u16(s.length), Buffer.from(s, 'utf16le'), u16(0)]);
    offsets.push(u32(offset));
    blobs.push(blob);
    offset += blob.length;
  }
  return chunk(1, [u32(strings.length), u32(0), u32(0), u32(28 + 4 * strings.length), u32(0)],
    [...offsets, ...blobs, Buffer.alloc((4 - offset % 4) % 4)]);
}

const none = u32(-1), prefix = ref('android'), uri = ref(namespace);
const xml = ['<?xml version="1.0" encoding="utf-8"?>'];
const nodes = [];
function node(type, fields) {
  nodes.push(chunk(type, [u32(xml.length), none], fields));
}
function attribute(key, value) {
  const ns = key === 'package' ? none : uri;
  assert(ns === none || ids[key]);
  let type, data, raw = none;
  if (typeof value === 'boolean') {
    type = 0x12; data = u32(value ? -1 : 0);
  } else if (Number.isInteger(value)) {
    type = 0x10; data = u32(value);
  } else if (key === 'theme') {
    assert.equal(value, theme);
    type = 1; data = u32(0x0103022f);
  } else {
    type = 3; data = raw = ref(value);
  }
  return Buffer.concat([ns, ref(key), raw, u16(8), Buffer.from([0, type]), data]);
}
function element([name, attributes, children = []], level = 0) {
  const indent = '    '.repeat(level);
  const attrs = Object.entries(attributes).sort(([a], [b]) =>
    (ids[a] || 0xffffffff) - (ids[b] || 0xffffffff));
  let line = indent + '<' + name;
  if (!level) line += ' xmlns:android="' + namespace + '"';
  for (const [key, value] of attrs) {
    assert(!/["<&]/.test(String(value)));
    line += ' ' + (key === 'package' ? '' : 'android:') + key + '="' + value + '"';
  }
  xml.push(line + (children.length ? '>' : ' />'));
  const tag = ref(name);
  node(0x0102, [none, tag, u16(20), u16(20), u16(attrs.length), u16(0), u16(0), u16(0),
    ...attrs.map(([key, value]) => attribute(key, value))]);
  children.forEach(child => element(child, level + 1));
  if (children.length) xml.push(indent + '</' + name + '>');
  node(0x0103, [none, tag]);
}
node(0x0100, [prefix, uri]);
element(manifest);
node(0x0101, [prefix, uri]);
const resourceMap = chunk(0x0180, [], Object.values(ids).map(u32));
const binary = chunk(3, [], [stringPool(), resourceMap, ...nodes]);
fs.writeFileSync(path.join(__dirname, 'AndroidManifest.source.xml'), xml.join('\n') + '\n');
fs.writeFileSync(path.join(__dirname, 'AndroidManifest.xml'), binary);
