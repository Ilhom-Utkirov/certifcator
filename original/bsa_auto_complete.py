#!/usr/bin/env python3
"""
edu.bsa.uz (BSA / Argos LMS) course auto-completer + certificate fetcher.

Usage:
  python3 bsa_auto_complete.py <courseId> [--token JWT | --token-file PATH] [--out DIR]

Token = raw JWT from localStorage key "accessToken" on edu.bsa.uz.
Idempotent: safe to re-run on already-completed courses.
"""
import argparse, json, os, sys, urllib.request, urllib.error

BASE = "https://edu.bsa.uz/api/LMS"


def api(path, method="GET", token=None, body=None, accept="application/json"):
    req = urllib.request.Request(BASE + path, method=method)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Accept", accept)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    else:
        # POST without a body -> nginx 411 Length Required without this header
        req.add_header("Content-Length", "0")
    try:
        with urllib.request.urlopen(req, data=data, timeout=60) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def jget(path, token):
    st, raw = api(path, token=token)
    try:
        return st, json.loads(raw)
    except Exception:
        return st, raw


def tree_leaves(node, module=None):
    if node.get("datatype") == 1:
        module = node.get("key")
    kids = node.get("children")
    if not kids:
        yield module, node.get("gpmId"), node.get("key"), node.get("label")
        return
    for c in kids:
        yield from tree_leaves(c, module)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("course_id", type=int)
    ap.add_argument("--token")
    ap.add_argument("--token-file", default="token.txt")
    ap.add_argument("--out", default=".")
    a = ap.parse_args()
    token = a.token or open(a.token_file).read().strip()
    cid = a.course_id

    # 1. course tree (learner role: only the Mobile variant returns content)
    st, tree = jget(f"/Mobile/GetCourseContentTree?courseId={cid}", token)
    root = tree.get("result") if isinstance(tree, dict) else None
    if not root:
        sys.exit(f"course tree failed: HTTP {st} {str(tree)[:200]}")
    print("course:", (root.get("label") or "")[:80], "| isCertificate:", root.get("isCertificate"))

    # 2. start course (idempotent)
    api(f"/CourseProgress/StartCourse?courseId={cid}", "POST", token)

    # 3. mark every lesson/content item done
    done = 0
    for moduleId, gpmId, lessonId, label in tree_leaves(root):
        q = f"courseId={cid}&moduleId={moduleId}&gpmId={gpmId}"
        api(f"/CourseProgress/StartGeneralTask?{q}", "POST", token)
        api(f"/CourseProgress/FinishGeneralTask?{q}", "POST", token)
        done += 1
    print("lessons finished:", done)

    st, prog = jget(f"/CourseProgress/UserCourseProgress?courseId={cid}", token)
    print("progress:", prog)

    # 4. final quiz (if the course has one)
    st, quizzes = jget(f"/StudyProgramExam/GetCourseQuizList?courseId={cid}", token)
    quiz_id = quizzes[0]["id"] if isinstance(quizzes, list) and quizzes else None
    if quiz_id:
        _, qdata = jget(f"/Mobile/GetAllQuestionsByQuizId?courseId={cid}&quizId={quiz_id}", token)
        _, variant = jget(f"/QuizLevelQuestion/GetAllQuestionsByQuizId?courseId={cid}&quizId={quiz_id}", token)
        variant_id = variant.get("item2") if isinstance(variant, dict) else None
        questions = []
        for lvl in qdata.get("result") or []:
            for cat in lvl.get("quizQuestionCategories") or []:
                questions += [q["id"] for q in cat.get("quizQuestions") or []]
        payload = {"quizId": quiz_id, "quizQuestions": []}
        for qid in questions:
            _, q = jget(f"/QuizQuestion/GetQuestionById?questionId={qid}", token)
            payload["quizQuestions"].append({
                "quizQuestionId": qid,
                "answers": [{"answerId": ans["id"],
                             "state": bool(ans.get("isRight")),
                             "answerMatchId": ans.get("answerMatchId")}
                            for ans in q.get("quizQuestionAnswers") or []],
            })
        st, raw = api(f"/QuizResult/QuizResultSaveJson?variantId={variant_id}", "POST", token, payload)
        print("save answers:", st, raw[:60])
        st, raw = api(f"/QuizResult/CheckQuizSolvedByUser?quizId={quiz_id}&courseId={cid}&variantId={variant_id}",
                      "POST", token)
        print("check solved:", st, raw[:60])
        _, res = jget(f"/QuizResult/GetQuizDataQuizResults?quizId={quiz_id}", token)
        print("isPassed:", res.get("isPassed"), "| results:", res.get("quizResults"))
    else:
        print("no final quiz for this course")

    # 5. certificate
    st, pdf = api(f"/Certificate/CreateOrGetCertificate?courseId={cid}", "POST", token,
                  accept="application/octet-stream")
    if st == 200 and pdf[:4] == b"%PDF":
        out = os.path.join(a.out, f"sertifikat_{cid}.pdf")
        with open(out, "wb") as f:
            f.write(pdf)
        print("certificate saved:", out, len(pdf), "bytes")
    else:
        print("certificate not issued yet: HTTP", st, pdf[:200])

    # 6. verify record
    _, certs = jget("/Certificate/GetCertificatesByUserId", token)
    for c in certs if isinstance(certs, list) else []:
        if c.get("courseId") == cid:
            print("cert:", c.get("certificateSeria"), c.get("certificateNumber"),
                  "given:", c.get("givenTime"), "active:", c.get("certificateActive"))
            print("verify: https://edu.bsa.uz/certificate/" + c.get("id"))


if __name__ == "__main__":
    main()
