#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <inttypes.h>
#include "SHA3.h"

int *updateState(uint64_t *state, uint64_t *inputData, size_t inputLength, int rWords, int *result, size_t outputBytes);

static void Algorithm1(uint64_t *state){
	uint64_t parity[5];
	memset(parity, 0, sizeof(parity));

	for (int x = 0; x < 5; x++){
			for (int z = 63; z >= 0; z--){
				for (int y = 0; y < 5; y++){
					parity[x] ^= state[x + 5*y] & (1ULL << z);
			}
		}
	}


	for (int x = 0; x < 5; x++){
		for (int y = 0; y < 5; y++){
				state[x + 5*y] ^= parity[(x + 4) % 5] ^ (parity[(x + 1) % 5] << 1 | parity[(x + 1) % 5]  >> 63);
		}
	}
}


static void Algorithm2(uint64_t *state){
	int offset_table[] = {0, 63, 2, 36, 37, 28, 20, 58, 9, 44, 61, 54, 21, 39, 25, 23, 19, 49, 43, 56, 46, 62, 3, 8, 50};

	for (int s = 1; s < 25; s++){
		state[s] = (state[s]  >> offset_table[s]) | (state[s]  << (64 - offset_table[s]));
	}

}

static void Algorithm3(uint64_t *state){
	int permutations_table[] = {5, 3, 18, 17, 11, 7, 10, 1, 6, 9, 22, 14, 20, 2, 12, 13, 19, 23, 15, 4, 24, 21, 8, 16};

	uint64_t tmp = state[5];

	for (int s = 0; s < 23; s++){
		state[permutations_table[s]] = state[permutations_table[s+1]];
	}
	state[16] = tmp;
}

static void Algorithm4(uint64_t *state){

	uint64_t first_x, second_x;

	for (int y = 0; y < 5; y++){
		first_x = state[5 * y];
		second_x = state[5 * y + 1];

		for (int x = 0; x < 3; x++){
			state[x + 5 * y] ^= ~state[x + 1 + 5 * y] & state[x + 2 + 5 * y];
		}
		state[3 + 5 * y] ^= ~state[4 + 5 * y] & first_x;
		state[4 + 5 * y] ^= ~first_x & second_x;

	}

}

static void Algorithm5(uint64_t *state, int round){
	uint64_t round_constants[] = {1, 32898, 9223372036854808714U, 9223372039002292224U, 32907, 2147483649, 9223372039002292353U, 9223372036854808585U, 138, 136, 2147516425, 2147483658, 2147516555, 9223372036854775947U, 9223372036854808713U, 9223372036854808579U, 9223372036854808578U, 9223372036854775936U, 32778, 9223372039002259466U, 9223372039002292353U, 9223372036854808704U, 2147483649, 9223372039002292232U};

	state[0] ^= round_constants[round];

}


static void ComputeAllRounds(uint64_t *state){
	for (int r = 0; r < 24; r++){
		Algorithm1(state);
		Algorithm2(state);
		Algorithm3(state);
		Algorithm4(state);
		Algorithm5(state, r);
		}
}


static void GetResult(uint64_t *state, int *result, int expected_bytes){
	int current_bytes = 0;

	int current_state_row = 0;

	while (current_bytes < expected_bytes){
	    for (int i = 0; i < 8; i++) {
	        result[current_bytes] = (state[current_state_row] >> (i * 8)) & 0xFF;
	        current_bytes++;

	        if (current_bytes == expected_bytes){
	        	break;
	        }

	    }
	    current_state_row++;
	}
}

static void GetFullResult(uint64_t *state, int *result, size_t expected_bytes, int round_extract_length){
	int current_bytes = 0;
	int total_bytes = 0;
	int current_state_row = 0;

	while (total_bytes < expected_bytes){
		while (current_bytes < round_extract_length){
			for (int i = 0; i < 8; i++) {
				result[current_bytes] = (state[current_state_row] >> (i * 8)) & 0xFF;
				current_bytes++;
				total_bytes++;

				if (current_bytes == round_extract_length){
					break;
				}

			}
			current_state_row++;
		}

		ComputeAllRounds(state);
		current_state_row = 0;
		current_bytes = 0;
	}
}



static void b2h(int *data, int data_length){
	int tmp;
	for (int i = 0; i < data_length; i++){
	    tmp = data[i];
	    data[i] = 0;
		for (int j = 7; j >= 0; j--) {
	        data[i] += (tmp & 1) << j;
	        tmp >>= 1;

	    }
	}
}


static void h2b(int *data, int data_length){
	int tmp;
	for (int i = 0; i < data_length; i++){
		    tmp = data[i];
		    data[i] = 0;
			for (int j = 7; j >= 0; j--) {
		        data[i] += (tmp & 1) << j;
		        tmp >>= 1;

		    }
		}
}


static void PrintState(uint64_t *state, int state_length){
	printf("\n");
	for (int x = 0; x < state_length; x++){
		printf("%" PRIu64 "\n", state[x]);
	}
	printf("\n");

}


static void PrepareInput(char *input, uint64_t *inputBuffer, size_t *allocatedBuffer, size_t *usedBuffer, int r, int applyPadding){
	uint64_t currentPart = 0;
	int tmp;
	int j = 0;

	for (int i = 0; i < strlen(input); i++){
		tmp = input[i];
		currentPart ^= ((uint64_t)tmp << j);
		j += 8;

		if (j > 56){
			inputBuffer[*usedBuffer] = currentPart;
			*usedBuffer += 1;
			currentPart = 0;
			j = 0;
			if (*usedBuffer == *allocatedBuffer){
				*allocatedBuffer += r;
				uint64_t *temp = (uint64_t*)realloc(inputBuffer, *allocatedBuffer * sizeof(uint64_t));
				for (int i = *allocatedBuffer -r + 1; i < *allocatedBuffer; i++){
					inputBuffer[i] = 0;
				}
				inputBuffer = temp;
			}

		}
	}
	if (j != 0){
		inputBuffer[*usedBuffer] = currentPart;
	}

	if (applyPadding == 1){
		inputBuffer[*usedBuffer] ^= (6ULL << j);
		inputBuffer[*allocatedBuffer-1] ^= 9223372036854775808U;
	}
}




static void Keccak(char *input, int d, int r){
	uint64_t state[25]; // 1D array of state, number = x + 5y;

	size_t allocatedBuffer = r;
	size_t usedBuffer = 0;
	uint64_t *inputBuffer = (uint64_t*)malloc(r * sizeof(uint64_t));
	size_t currentlyProcessed = 0;

	memset(state, 0, sizeof(state));
	int result[d];

	PrepareInput(input, inputBuffer, &allocatedBuffer, &usedBuffer, r, 1);

	while (currentlyProcessed < allocatedBuffer){
		for (int i = 0 ; i < r; i++){
			state[i] ^= inputBuffer[currentlyProcessed + i];
		}
		ComputeAllRounds(state);
		currentlyProcessed += r;
	}

	GetResult(state, result, d);

	for (int i = 0; i < d; i++){
		printf("%x", result[i]);
	}

	free(inputBuffer);

}


static void Keccak2(char *input, size_t d, int r){
	uint64_t state[25]; // 1D array of state, number = x + 5y;

	size_t allocatedBuffer = r;
	size_t usedBuffer = 0;
	uint64_t *inputBuffer = (uint64_t*)malloc(r * sizeof(uint64_t));
	size_t currentlyProcessed = 0;

	memset(state, 0, sizeof(state));

	size_t allocatedResult = ((d/(8*r))+1)*r*8;
	int result[allocatedResult];
	memset(result, 0, sizeof(result));

	PrepareInput(input, inputBuffer, &allocatedBuffer, &usedBuffer, r, 1);

	updateState(state, inputBuffer, allocatedBuffer, r, result, d);


//	while (currentlyProcessed < allocatedBuffer){
//		for (int i = 0 ; i < r; i++){41.
//			state[i] ^= inputBuffer[currentlyProcessed + i];
//		}
//		ComputeAllRounds(state);
//		currentlyProcessed += r;
//	}
//
//	GetResult(state, result, d);

	for (int i = 0; i < d; i++){
		printf("%x", result[i]);
	}

	free(inputBuffer);

}

void SHA3_224(char *input){
	int d = 28; // bytes
	int r = 18; // 8 bytes words
	Keccak(input, d, r);
}


void SHA3_224_2(char *input){
	int d = 28; // bytes
	int r = 18; // 8 bytes words
	Keccak2(input, d, r);
}



void SHA3_256(char *input){
	int d = 32;
	int r = 17;
	Keccak(input, d, r);
}

void SHA3_384(char *input){
	int d = 48;
	int r = 13;
	Keccak(input, d, r);
}

void SHA3_512(char *input){
	int d = 64;
	int r = 9;
	Keccak(input, d, r);
}


int *updateState(uint64_t *state, uint64_t *inputData, size_t inputLength, int rWords, int *result, size_t outputBytes){
	size_t processedInput = 0;
	size_t computedOutputLength = 0;

	while (processedInput < inputLength){
		for (int i = 0; i < rWords; i++){
			state[i] ^= inputData[processedInput];
			processedInput++;
		}

		ComputeAllRounds(state);
	}


	GetFullResult(state, result, outputBytes, rWords*8);

	return result;


}


int main(){
	char *input = "H";
	SHA3_224(input);
	printf("\n");
	SHA3_224_2(input);
	printf("\n");
	SHA3_224(input);

}

