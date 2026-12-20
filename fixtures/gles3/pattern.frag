#version 300 es
precision highp float;
precision highp int;

uniform int swap_red_blue;
uniform int vertical_cut;
layout(location = 0) out vec4 pixel;

void main() {
    bool left = gl_FragCoord.x < float(vertical_cut);
    bool bottom = gl_FragCoord.y < 16.0;
    vec4 base;
    if (bottom) {
        base = left ? vec4(1.0, 0.0, 0.0, 1.0) : vec4(0.0, 1.0, 0.0, 1.0);
    } else {
        base = left ? vec4(0.0, 0.0, 1.0, 1.0) : vec4(1.0, 1.0, 0.0, 1.0);
    }
    pixel = swap_red_blue == 0 ? base : base.bgra;
}
