import { createRequire } from "node:module";
import {
  scanSourceCodeForDiagnostics,
  type EditorSecurityDiagnostic,
} from "./security-diagnostics";

/**
 * VS CODE EXTENSION ENTRYPOINT — AI DEFENSE REAL-TIME SECURITY SHIELD
 * Dùng giao diện structural `VsCodeApiLike` để biên dịch sạch 0 lỗi cả dưới root monorepo `tsc --noEmit`
 * lẫn khi đóng gói chạy thật trong VS Code Extension Host!
 */

export interface VsCodeDisposable {
  dispose(): void;
}

export interface VsCodeTextDocumentLike {
  uri: { toString(): string; fsPath?: string };
  fileName: string;
  languageId: string;
  getText(): string;
}

export interface VsCodeExtensionContextLike {
  subscriptions: VsCodeDisposable[];
}

export interface VsCodeDiagnosticCollectionLike extends VsCodeDisposable {
  set(uri: unknown, diagnostics: unknown[]): void;
  delete(uri: unknown): void;
  clear(): void;
}

export interface VsCodeApiLike {
  DiagnosticSeverity: { Error: number; Warning: number; Information: number };
  CodeActionKind: { QuickFix: unknown };
  Range: new (startLine: number, startCol: number, endLine: number, endCol: number) => unknown;
  Diagnostic: new (range: unknown, message: string, severity?: number) => {
    code?: string;
    source?: string;
  };
  CodeAction: new (title: string, kind?: unknown) => {
    edit?: unknown;
    diagnostics?: unknown[];
    isPreferred?: boolean;
  };
  WorkspaceEdit: new () => {
    replace(uri: unknown, range: unknown, newText: string): void;
  };
  languages: {
    createDiagnosticCollection(name: string): VsCodeDiagnosticCollectionLike;
    registerCodeActionsProvider(
      selector: unknown,
      provider: {
        provideCodeActions(document: VsCodeTextDocumentLike, range: unknown): unknown[];
      },
      metadata?: unknown,
    ): VsCodeDisposable;
  };
  workspace: {
    textDocuments: readonly VsCodeTextDocumentLike[];
    onDidOpenTextDocument(listener: (doc: VsCodeTextDocumentLike) => void): VsCodeDisposable;
    onDidChangeTextDocument(listener: (ev: { document: VsCodeTextDocumentLike }) => void): VsCodeDisposable;
    onDidSaveTextDocument(listener: (doc: VsCodeTextDocumentLike) => void): VsCodeDisposable;
    onDidCloseTextDocument(listener: (doc: VsCodeTextDocumentLike) => void): VsCodeDisposable;
  };
  window: {
    activeTextEditor?: { document: VsCodeTextDocumentLike };
    showInformationMessage(msg: string): void;
  };
  commands: {
    registerCommand(command: string, callback: () => void): VsCodeDisposable;
  };
}

const SUPPORTED_LANGUAGES = new Set(["typescript", "javascript", "typescriptreact", "javascriptreact", "python", "json"]);

let cachedDiagnosticsByUri = new Map<string, EditorSecurityDiagnostic[]>();

function loadRuntimeVsCodeApi(): VsCodeApiLike {
  const req = createRequire(import.meta.url);
  return req("vscode") as VsCodeApiLike;
}

export function activate(
  context: VsCodeExtensionContextLike,
  injectedApi?: VsCodeApiLike,
): { scanDocument: (doc: VsCodeTextDocumentLike) => EditorSecurityDiagnostic[] } {
  const vscode = injectedApi ?? loadRuntimeVsCodeApi();
  const collection = vscode.languages.createDiagnosticCollection("ai-defense-security");
  context.subscriptions.push(collection);

  const scanDocument = (doc: VsCodeTextDocumentLike): EditorSecurityDiagnostic[] => {
    if (!SUPPORTED_LANGUAGES.has(doc.languageId)) {
      return [];
    }
    const report = scanSourceCodeForDiagnostics(doc.getText(), doc.fileName);
    cachedDiagnosticsByUri.set(doc.uri.toString(), report.diagnostics);

    const vsDiags = report.diagnostics.map((d) => {
      const range = new vscode.Range(d.line, d.startCol, d.line, d.endCol);
      const sev =
        d.severity === "ERROR"
          ? vscode.DiagnosticSeverity.Error
          : d.severity === "WARNING"
            ? vscode.DiagnosticSeverity.Warning
            : vscode.DiagnosticSeverity.Information;
      const diag = new vscode.Diagnostic(range, d.message, sev);
      diag.code = d.code;
      diag.source = "AI Defense";
      return diag;
    });

    collection.set(doc.uri, vsDiags);
    return report.diagnostics;
  };

  // Quét tất cả tệp đang mở khi khởi động Extension
  for (const doc of vscode.workspace.textDocuments) {
    scanDocument(doc);
  }

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => scanDocument(doc)),
    vscode.workspace.onDidChangeTextDocument((ev) => scanDocument(ev.document)),
    vscode.workspace.onDidSaveTextDocument((doc) => scanDocument(doc)),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      cachedDiagnosticsByUri.delete(doc.uri.toString());
      collection.delete(doc.uri);
    }),
  );

  // Đăng ký Quick Fix tự động (XML Sandbox + Canary Token / Đổi gói Slopsquatting / Thay Secret bằng env)
  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(
      ["typescript", "javascript", "python", "json"],
      {
        provideCodeActions(document: VsCodeTextDocumentLike): unknown[] {
          const diags = cachedDiagnosticsByUri.get(document.uri.toString()) ?? [];
          const actions: unknown[] = [];

          for (const d of diags) {
            if (!d.quickFix) continue;
            const fix = new vscode.CodeAction(d.quickFix.title, vscode.CodeActionKind.QuickFix);
            const edit = new vscode.WorkspaceEdit();
            edit.replace(
              document.uri,
              new vscode.Range(
                d.quickFix.startLine,
                d.quickFix.startCol,
                d.quickFix.endLine,
                d.quickFix.endCol,
              ),
              d.quickFix.replacementText,
            );
            fix.edit = edit;
            fix.isPreferred = true;
            actions.push(fix);
          }
          return actions;
        },
      },
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] },
    ),
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("aiDefense.scanActiveFile", () => {
      const activeDoc = vscode.window.activeTextEditor?.document;
      if (!activeDoc) return;
      const found = scanDocument(activeDoc);
      vscode.window.showInformationMessage(
        found.length === 0
          ? "AI Defense: Không phát hiện lỗ hổng bí mật, System Prompt yếu hoặc Slopsquatting."
          : `AI Defense: Phát hiện ${found.length} vấn đề bảo mật trong ${activeDoc.fileName}.`,
      );
    }),
  );

  return { scanDocument };
}

export function deactivate(): void {
  cachedDiagnosticsByUri.clear();
}
