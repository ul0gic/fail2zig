import { defineCollection } from 'astro:content';
import { z } from 'astro/zod';
import { githubDocs } from './lib/docs-loader';

const docs = defineCollection({
  loader: githubDocs(),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    sidebar_position: z.number(),
    category: z.string(),
    last_verified: z.string(),
    source_path: z.string(),
    revision: z.string().regex(/^[a-f\d]{40}$/),
  }),
});

export const collections = { docs };
