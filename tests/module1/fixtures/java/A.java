class A {
    void run(Request request) {
        String input = request.getParameter("cmd");
        B.pass(input);
    }
}
