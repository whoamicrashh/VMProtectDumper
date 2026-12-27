










#include "vm_devirt.h"
#include "smtengine.h"

#ifdef HAVE_Z3
#include <z3.h>
#endif

static int g_backend = SMT_BACKEND_AUTO;

void smt_solver_set_backend(int backend) { g_backend = backend; }
int  smt_solver_backend(void) { return g_backend; }

const char *smt_solver_backend_name(void)
{
#ifdef HAVE_Z3
    if (g_backend == SMT_BACKEND_Z3 ||
        (g_backend == SMT_BACKEND_AUTO))
        return "z3";
    return "builtin-cdcl";
#else
    return "builtin-cdcl";
#endif
}

int smt_z3_available(void)
{
#ifdef HAVE_Z3
    return 1;
#else
    return 0;
#endif
}

#ifdef HAVE_Z3

const char *smtr_z3_version(void)
{
    static char vbuf[32];
    snprintf(vbuf, sizeof(vbuf), "%s", Z3_get_full_version());
    return vbuf;
}

int smt_z3_solve_smt2(const char *smt2, char *model_out, size_t model_cap,
                      char *err_out, size_t err_cap)
{
    Z3_config cfg = Z3_mk_config();
    Z3_context ctx = Z3_mk_context(cfg);
    Z3_del_config(cfg);

    Z3_ast_vector av = Z3_parse_smtlib2_string(ctx, smt2,
                                               0, NULL, NULL,
                                               0, NULL, NULL);
    if (Z3_get_error_code(ctx) != Z3_OK || av == NULL) {
        if (err_out && err_cap)
            snprintf(err_out, err_cap, "z3 parse: %s",
                     Z3_get_error_msg(ctx, Z3_get_error_code(ctx)));
        if (av) Z3_ast_vector_dec_ref(ctx, av);
        Z3_del_context(ctx);
        return -2;
    }

    Z3_solver s = Z3_mk_solver(ctx);
    Z3_solver_inc_ref(ctx, s);
    if (av) {
        unsigned n = Z3_ast_vector_size(ctx, av);
        for (unsigned k = 0; k < n; k++) {
            Z3_ast one = Z3_ast_vector_get(ctx, av, k);
            if (one) Z3_solver_assert(ctx, s, one);
        }
    }
    if (Z3_get_error_code(ctx) != Z3_OK) {
        if (err_out && err_cap)
            snprintf(err_out, err_cap, "z3 assert: %s",
                     Z3_get_error_msg(ctx, Z3_get_error_code(ctx)));
        Z3_solver_dec_ref(ctx, s);
        Z3_del_context(ctx);
        return -2;
    }

    Z3_lbool r = Z3_solver_check(ctx, s);
    int ret;
    if (r == Z3_L_TRUE) {
        Z3_model m = Z3_solver_get_model(ctx, s);
        Z3_model_inc_ref(ctx, m);
        ret = 1;
        if (model_out && model_cap) {
            if (m) {
                Z3_string ms = Z3_model_to_string(ctx, m);
                snprintf(model_out, model_cap, "%s", ms);
            } else {
                snprintf(model_out, model_cap, "(no model)");
            }
        }
        if (m) Z3_model_dec_ref(ctx, m);
    } else if (r == Z3_L_FALSE) {
        ret = 0;
    } else {
        if (err_out && err_cap)
            snprintf(err_out, err_cap, "z3 unknown");
        ret = -2;
    }
    Z3_solver_dec_ref(ctx, s);
    if (av) Z3_ast_vector_dec_ref(ctx, av);
    Z3_del_context(ctx);
    return ret;
}

#else

const char *smtr_z3_version(void) { return "z3 not built in"; }

int smt_z3_solve_smt2(const char *smt2, char *model_out, size_t model_cap,
                      char *err_out, size_t err_cap)
{
    (void)smt2; (void)model_out; (void)model_cap;
    if (err_out && err_cap)
        snprintf(err_out, err_cap, "built without z3");
    return -1;
}

#endif
