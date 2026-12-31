'use strict';

const fs = require('fs');
const path = require('path');
const vscode = require('vscode');
const { LanguageClient, TransportKind } = require('vscode-languageclient/node');

let client = null;

function resolveServerPath(configuredPath) {
  if (path.isAbsolute(configuredPath)) {
    return configuredPath;
  }
  const folders = vscode.workspace.workspaceFolders;
  if (folders && folders.length > 0) {
    return path.join(folders[0].uri.fsPath, configuredPath);
  }
  return configuredPath;
}

function activate(context) {
  const config = vscode.workspace.getConfiguration('sparlang');
  const configuredLsp = config.get('lspPath', 'bin/spar-lsp');
  const serverCommand = resolveServerPath(configuredLsp);

  if (!fs.existsSync(serverCommand)) {
    vscode.window.showWarningMessage(
      `SparLang LSP binary not found at "${serverCommand}". Build it from the repository root with: ./bin/spar build tools/spar_lsp.spar --sandbox -o bin/spar-lsp (or configure "sparlang.lspPath").`
    );
    return undefined;
  }

  const folders = vscode.workspace.workspaceFolders;
  const cwd = folders && folders.length > 0 ? folders[0].uri.fsPath : undefined;

  const serverOptions = {
    command: serverCommand,
    args: [],
    transport: TransportKind.stdio,
    options: cwd ? { cwd } : {}
  };

  const watcher = vscode.workspace.createFileSystemWatcher('**/*.spar');
  context.subscriptions.push(watcher);

  const clientOptions = {
    documentSelector: [{ scheme: 'file', language: 'spar' }],
    synchronize: {
      fileEvents: watcher
    }
  };

  client = new LanguageClient(
    'sparlang',
    'SparLang Language Server',
    serverOptions,
    clientOptions
  );

  context.subscriptions.push(client);
  return client.start();
}

function deactivate() {
  if (!client) {
    return undefined;
  }
  return client.stop();
}

module.exports = {
  activate,
  deactivate
};
