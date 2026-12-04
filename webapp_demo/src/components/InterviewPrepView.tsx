import React, { useState } from 'react';
import { BookOpenCheck, ChevronRight } from 'lucide-react';
import { INTERVIEW_TOPICS } from '../data/interviewPrep';

export const InterviewPrepView: React.FC = () => {
  const [selectedId, setSelectedId] = useState<string>(INTERVIEW_TOPICS[0].id);
  const activeTopic =
    INTERVIEW_TOPICS.find((t) => t.id === selectedId) ?? INTERVIEW_TOPICS[0];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
      {/* Left: Topic Index */}
      <div className="lg:col-span-5 xl:col-span-4 bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-2">
        <div className="px-2 pb-2 border-b border-slate-800">
          <h2 className="text-sm font-semibold text-slate-100">
            Security Engineering Interview Guide
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Select a topic to review architecture rationale and defense trade-offs.
          </p>
        </div>

        <div className="space-y-1.5 pt-1">
          {INTERVIEW_TOPICS.map((topic) => {
            const isActive = topic.id === activeTopic.id;
            return (
              <button
                key={topic.id}
                type="button"
                onClick={() => setSelectedId(topic.id)}
                className={`w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-md text-left transition-colors ${
                  isActive
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                    : 'text-slate-300 hover:bg-slate-800/60 border border-transparent'
                }`}
              >
                <div className="min-w-0">
                  <div className="text-xs font-semibold truncate">
                    {topic.number}. {topic.title}
                  </div>
                  <div className="text-xs text-slate-400 truncate mt-0.5">
                    {topic.coreQuestion}
                  </div>
                </div>
                <ChevronRight className="w-4 h-4 shrink-0 opacity-60" />
              </button>
            );
          })}
        </div>
      </div>

      {/* Right: Deep-Dive Explanation */}
      <div className="lg:col-span-7 xl:col-span-8 bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-6">
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <div className="text-xs font-medium text-emerald-400">
              Topic {activeTopic.number} of 06
            </div>
            <h3 className="text-xl font-semibold text-slate-100 mt-1 text-balance">
              {activeTopic.title}
            </h3>
            <p className="text-sm text-slate-300 mt-1.5">{activeTopic.coreQuestion}</p>
          </div>
          <BookOpenCheck className="w-5 h-5 text-emerald-400 shrink-0 mt-1" />
        </div>

        <div className="space-y-2">
          <h4 className="text-xs font-semibold text-slate-400">Executive Summary</h4>
          <p className="text-sm text-slate-200 leading-relaxed">{activeTopic.conciseAnswer}</p>
        </div>

        <div className="space-y-3">
          <h4 className="text-xs font-semibold text-slate-400">
            Key Technical Points to Explain in Interviews
          </h4>
          <ul className="space-y-2.5">
            {activeTopic.engineeringDetails.map((point, idx) => (
              <li
                key={idx}
                className="text-sm text-slate-300 leading-relaxed bg-[#0B0F17] border border-slate-800 rounded-md p-3.5"
              >
                {point}
              </li>
            ))}
          </ul>
        </div>

        <div className="rounded-md bg-[#0B0F17] border border-amber-500/30 p-4 space-y-1">
          <div className="text-xs font-semibold text-amber-400">Common Engineering Pitfall</div>
          <p className="text-xs text-slate-300 leading-relaxed">{activeTopic.commonPitfall}</p>
        </div>
      </div>
    </div>
  );
};
