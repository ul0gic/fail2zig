import { getCollection } from 'astro:content';
import type { APIRoute } from 'astro';
import { docUrl } from '@/lib/docs-source';

export const GET: APIRoute = async () => {
  const docs = await getCollection('docs');
  return Response.json(
    docs.map((doc) => ({
      title: doc.data.title,
      url: docUrl(doc.id),
      text: (doc.body ?? '')
        .replace(/^---\n[\s\S]*?\n---\n/, '')
        .replace(/<[^>]*>/g, '')
        .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
        .replace(/[`#*|]/g, '')
        .replace(/\s+/g, ' ')
        .trim(),
    })),
  );
};
