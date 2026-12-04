import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode, FolderTree } from 'lucide-react';
import { PYTHON_CORE_FILES, PortfolioFile } from '../data/pythonCoreFiles';
import { PYTHON_APP_FILES } from '../data/pythonAppFiles';
import { triggerFileDownload } from '../engine/reporter';

const ALL_FILES: PortfolioFile[] = [...PYTHON_CORE_FILES, ...PYTHON_APP_FILES];

const CATEGORIES: PortfolioFile['category'][] = [
  'Config & Docs',
  'Core Engine',
  'CLI & Web',
  'Tests',
];

export const PythonPackageView: React.FC = () => {
  const [selectedPath, setSelectedPath] = useState<string>(ALL_FILES[0].path);
  const [copied, setCopied] = useState<boolean>(false);

  const activeFile = useMemo(
    () => ALL_FILES.find((f) => f.path === selectedPath) ?? ALL_FILES[0],
    [selectedPath]
  );

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeFile.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback ignored
    }
  };

  const handleDownloadFile = () => {
    const filename = activeFile.path.split('/').pop() ?? 'file.txt';
    triggerFileDownload(filename, activeFile.content, 'text/plain;charset=utf-8');
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
      {/* Left: Project Tree */}
      <aside className="lg:col-span-4 xl:col-span-3 bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-5">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <FolderTree className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-slate-100">hashguard/</h2>
          </div>
          <span className="text-xs text-slate-400 tabular-nums">{ALL_FILES.length} files</span>
        </div>

        <div className="space-y-4">
          {CATEGORIES.map((category) => {
            const group = ALL_FILES.filter((f) => f.category === category);
            return (
              <div key={category} className="space-y-1">
                <div className="text-xs font-medium text-slate-400 px-2 pb-1">
                  {category}
                </div>
                {group.map((file) => {
                  const isActive = file.path === activeFile.path;
                  return (
                    <button
                      key={file.path}
                      type="button"
                      onClick={() => setSelectedPath(file.path)}
                      className={`w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md text-left text-xs font-mono transition-colors ${
                        isActive
                          ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                          : 'text-slate-300 hover:bg-slate-800/70 border border-transparent'
                      }`}
                    >
                      <FileCode className="w-3.5 h-3.5 shrink-0 opacity-75" />
                      <span className="truncate">{file.path}</span>
                    </button>
                  );
                })}
              </div>
            );
          })}
        </div>
      </aside>

      {/* Right: File Viewer */}
      <div className="lg:col-span-8 xl:col-span-9 bg-[#111827] border border-slate-800 rounded-lg flex flex-col overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-sm font-semibold font-mono text-slate-100">
              {activeFile.path}
            </div>
            <div className="text-xs text-slate-400 mt-0.5">{activeFile.summary}</div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy Code'}
            </button>
            <button
              type="button"
              onClick={handleDownloadFile}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              Download File
            </button>
          </div>
        </div>

        <div className="flex-1 bg-[#0B0F17] p-5 overflow-auto max-h-[680px]">
          <pre className="text-xs font-mono leading-relaxed text-slate-200 whitespace-pre">
            <code>{activeFile.content}</code>
          </pre>
        </div>
      </div>
    </div>
  );
};
