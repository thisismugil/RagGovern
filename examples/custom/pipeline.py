import logging
import os


def answer(query, services):
    documents = services.retrieve_documents(query, top_k=8)
    context = services.assemble_context(documents)
    logging.info("Retrieved context %s", context)
    result = services.generate_answer(context, model=os.getenv("GENERATION_MODEL"))
    return services.add_citations(result, documents)
