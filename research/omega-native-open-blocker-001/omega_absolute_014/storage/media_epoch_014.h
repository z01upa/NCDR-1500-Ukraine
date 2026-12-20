/* SPDX-License-Identifier: MIT
 * Lifetime rules for a private read-only optical cursor. Not an OS handle.
 * Caller serializes ordinary device events/read operations.
 */
#ifndef MEDIA_EPOCH_014_H
#define MEDIA_EPOCH_014_H

typedef struct { unsigned generation, attached; } MediaEpoch;
typedef struct { unsigned generation, open; } MediaTicket;
enum MediaStatus {
    MEDIA_IO = 0, MEDIA_OK = 1, MEDIA_EMPTY = 2, MEDIA_STALE = 3, MEDIA_CLOSED = 4
};

static inline int media_attach(MediaEpoch *e)
{
    if (e->attached || e->generation == ~0u)
        return 0;
    ++e->generation;
    e->attached = 1;
    return 1;
}

static inline void media_detach(MediaEpoch *e)
{
    e->attached = 0;
}

static inline enum MediaStatus media_issue(const MediaEpoch *e, MediaTicket *t)
{
    if (!e->attached)
        return MEDIA_EMPTY;
    t->generation = e->generation;
    t->open = 1;
    return MEDIA_OK;
}

static inline enum MediaStatus media_check(const MediaEpoch *e, const MediaTicket *t)
{
    if (!t->open)
        return MEDIA_CLOSED;
    if (!e->attached)
        return MEDIA_EMPTY;
    return e->generation == t->generation ? MEDIA_OK : MEDIA_STALE;
}

static inline void media_close(MediaTicket *t)
{
    t->open = 0;
}
#endif
