import React, { useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, ArrowUpDown, Search } from 'lucide-react';
import { EmptyState, ErrorState, LoadingState } from './StateViews';

export interface DataTableColumn<T> {
  key: string;
  header: string;
  align?: 'start' | 'end';
  sortValue?: (row: T) => string | number | bigint;
  render: (row: T) => React.ReactNode;
  width?: string;
}

export interface DataTableProps<T> {
  rows: readonly T[];
  columns: readonly DataTableColumn<T>[];
  getRowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  selectedRowKey?: string | null;
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  emptyTitle?: string;
  emptyDescription?: string;
  searchPlaceholder?: string;
  searchValue?: string;
  onSearchChange?: (next: string) => void;
  searchableText?: (row: T) => string;
  caption?: string;
  toolbarExtra?: React.ReactNode;
}

export function DataTable<T>({
  rows,
  columns,
  getRowKey,
  onRowClick,
  selectedRowKey,
  loading = false,
  error = null,
  onRetry,
  emptyTitle = 'No matching records',
  emptyDescription = 'Adjust your filters or search query to inspect records.',
  searchPlaceholder = 'Filter table...',
  searchValue,
  onSearchChange,
  searchableText,
  caption,
  toolbarExtra,
}: DataTableProps<T>) {
  const [internalSearch, setInternalSearch] = useState('');
  const [sortCol, setSortCol] = useState<string | null>(null);
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');

  const query = searchValue !== undefined ? searchValue : internalSearch;
  const setQuery = onSearchChange ?? setInternalSearch;

  const processedRows = useMemo(() => {
    const q = query.trim().toLowerCase();
    let list = [...rows];
    if (q && searchableText) {
      list = list.filter((row) => searchableText(row).toLowerCase().includes(q));
    }
    if (sortCol) {
      const col = columns.find((c) => c.key === sortCol);
      if (col?.sortValue) {
        const getter = col.sortValue;
        list.sort((a, b) => {
          const va = getter(a);
          const vb = getter(b);
          let cmp = 0;
          if (typeof va === 'bigint' && typeof vb === 'bigint') {
            cmp = va < vb ? -1 : va > vb ? 1 : 0;
          } else if (typeof va === 'number' && typeof vb === 'number') {
            cmp = va - vb;
          } else {
            cmp = String(va).localeCompare(String(vb));
          }
          return sortDir === 'asc' ? cmp : -cmp;
        });
      }
    }
    return list;
  }, [rows, query, searchableText, sortCol, sortDir, columns]);

  const toggleSort = (key: string) => {
    if (sortCol !== key) {
      setSortCol(key);
      setSortDir('asc');
    } else if (sortDir === 'asc') {
      setSortDir('desc');
    } else {
      setSortCol(null);
    }
  };

  if (loading) {
    return <LoadingState rows={5} />;
  }

  if (error) {
    return <ErrorState message={error} onRetry={onRetry} />;
  }

  return (
    <div className="polo-card overflow-hidden">
      {(searchableText || toolbarExtra) && (
        <div
          className="px-4 py-3 flex flex-wrap items-center justify-between gap-3 border-b"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          {searchableText ? (
            <div className="relative flex-1 min-w-[200px] max-w-sm">
              <Search
                className="h-4 w-4 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none"
                style={{ color: 'var(--fg-tertiary)' }}
                aria-hidden="true"
              />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={searchPlaceholder}
                aria-label={searchPlaceholder}
                className="polo-input w-full ps-9 pe-3 py-1.5 text-xs"
              />
            </div>
          ) : (
            <div />
          )}
          <div className="flex items-center gap-2 text-xs tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
            <span>{processedRows.length} rows</span>
            {toolbarExtra}
          </div>
        </div>
      )}

      {processedRows.length === 0 ? (
        <div className="p-4">
          <EmptyState title={emptyTitle} description={emptyDescription} />
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-start text-xs">
            {caption && <caption className="sr-only">{caption}</caption>}
            <thead>
              <tr
                className="border-b"
                style={{
                  backgroundColor: 'var(--surface-soft)',
                  borderColor: 'var(--border-default)',
                  color: 'var(--fg-secondary)',
                }}
              >
                {columns.map((col) => {
                  const isSorted = sortCol === col.key;
                  const ariaSort = isSorted
                    ? sortDir === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : 'none';
                  return (
                    <th
                      key={col.key}
                      scope="col"
                      aria-sort={col.sortValue ? ariaSort : undefined}
                      style={{ width: col.width }}
                      className={`px-4 py-2.5 font-semibold tracking-tight ${
                        col.align === 'end' ? 'text-end' : 'text-start'
                      }`}
                    >
                      {col.sortValue ? (
                        <button
                          type="button"
                          onClick={() => toggleSort(col.key)}
                          className="inline-flex items-center gap-1 hover:underline"
                          style={{ color: 'var(--fg-secondary)' }}
                        >
                          <span>{col.header}</span>
                          {isSorted ? (
                            sortDir === 'asc' ? (
                              <ArrowUp className="h-3 w-3" aria-hidden="true" />
                            ) : (
                              <ArrowDown className="h-3 w-3" aria-hidden="true" />
                            )
                          ) : (
                            <ArrowUpDown className="h-3 w-3 opacity-50" aria-hidden="true" />
                          )}
                        </button>
                      ) : (
                        col.header
                      )}
                    </th>
                  );
                })}
              </tr>
            </thead>
            <tbody>
              {processedRows.map((row) => {
                const key = getRowKey(row);
                const selected = selectedRowKey === key;
                const clickable = Boolean(onRowClick);
                return (
                  <tr
                    key={key}
                    tabIndex={clickable ? 0 : undefined}
                    onClick={clickable ? () => onRowClick?.(row) : undefined}
                    onKeyDown={
                      clickable
                        ? (e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              onRowClick?.(row);
                            }
                          }
                        : undefined
                    }
                    className={`border-b transition-colors ${clickable ? 'cursor-pointer polo-row-interactive' : ''}`}
                    style={{
                      borderColor: 'var(--border-subtle)',
                      backgroundColor: selected ? 'var(--brand-primary-tint)' : 'transparent',
                    }}
                  >
                    {columns.map((col) => (
                      <td
                        key={col.key}
                        className={`px-4 py-3 align-middle ${
                          col.align === 'end' ? 'text-end tabular-nums' : 'text-start'
                        }`}
                      >
                        {col.render(row)}
                      </td>
                    ))}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
