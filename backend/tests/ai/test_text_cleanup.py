from app.ai.rag.text_cleanup import retrieval_query, strip_markdown


def test_retrieval_query_drops_placeholders():
    q = "Το ΑΜΚΑ μου είναι [AMKA] και το email μου [EMAIL]. Πώς βγάζω πιστοποιητικό σπουδών;"
    assert retrieval_query(q) == "Το ΑΜΚΑ μου είναι και το email μου . Πώς βγάζω πιστοποιητικό σπουδών;"


def test_retrieval_query_never_empty():
    assert retrieval_query("[EMAIL]") == "[EMAIL]"


def test_strip_markdown_keeps_citations_and_placeholders():
    src = "## Προθεσμία\nΗ δήλωση γίνεται από **1 έως 20 Οκτωβρίου** [S1].\n* Στείλτε στο [EMAIL]\n__Σημείωση__: *όχι* εκπρόθεσμα [S2]."
    out = strip_markdown(src)
    assert out == "Προθεσμία\nΗ δήλωση γίνεται από 1 έως 20 Οκτωβρίου [S1].\n- Στείλτε στο [EMAIL]\nΣημείωση: όχι εκπρόθεσμα [S2]."


def test_strip_markdown_leaves_plain_text_and_math_alone():
    src = "Βαθμός = 0.4 * εργασία + 0.6 * εξέταση. Λίστα:\n- πρώτο\n- δεύτερο"
    assert strip_markdown(src) == src
